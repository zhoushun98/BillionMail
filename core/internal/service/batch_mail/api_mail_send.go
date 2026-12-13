// core/internal/service/batch_mail/api_mail_send.go
package batch_mail

import (
	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/mail_service"
	"billionmail-core/internal/service/maillog_stat"
	"billionmail-core/internal/service/public"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/gogf/gf/v2/database/gredis"
	"github.com/gogf/gf/v2/frame/g"
)

const (
	StatusPending = 0
	StatusSuccess = 2
	StatusFailed  = 3

	BatchSize    = 1000 // Number of items to process per batch
	WorkerCount  = 20   // Number of worker goroutines
	QueryTimeout = 15   // Query timeout duration (seconds)
	SendTimeout  = 15   // Send timeout duration (seconds)
	LockKey      = "api_mail_queue_lock"
	LockTimeout  = 60 * 2 // Lock timeout duration (seconds)

	// 每个发件人最多同时开几个 SMTP 发送协程（会话）
	maxSendersPerAddresser = 5
	// 同时处理的发件人分组数上限：一批里的发送协程数、SMTP 会话数不超过两者之积
	maxConcurrentAddressers = 4

	// 收件人已在 API 分组退订、本封不发时写进 api_mail_logs.error_message 的原因
	unsubscribedSkipReason = "Recipient has unsubscribed from the API contact group, not sent"
)

// ApiGroupName 是未绑定分组的 API 模板入队时自动创建的联系人分组名
func ApiGroupName(apiId int) string {
	return fmt.Sprintf("api_group_%d", apiId)
}

type ApiMailLog struct {
	Id        int64
	ApiId     int
	Recipient string
	Addresser string
	MessageId string
	Attribs   map[string]string `json:"attribs"`
}

// Cache data structure
type CacheData struct {
	// mu 保护下面的 map：同一批的多个发送协程会在缓存未命中时并发回填，
	// 不加锁会触发 concurrent map writes，这是 recover 不了的 fatal error，core 进程直接退出
	mu             sync.RWMutex
	ApiTemplates   map[int]entity.ApiTemplates
	EmailTemplates map[int]entity.EmailTemplate
	Contacts       map[string]entity.Contact
	// apiGroupIds 未绑定分组的 API 模板 id -> 自动分组 api_group_<id> 的 id（不存在为 0）
	apiGroupIds map[int]int
}

// 缓存未命中时的数据库查询，抽成变量便于单测替换（单测环境没有数据库）
var (
	fetchApiTemplate = func(ctx context.Context, id int) (entity.ApiTemplates, error) {
		var v entity.ApiTemplates
		err := g.DB().Model("api_templates").Where("id", id).Ctx(ctx).Scan(&v)
		return v, err
	}
	fetchEmailTemplate = func(ctx context.Context, id int) (entity.EmailTemplate, error) {
		var v entity.EmailTemplate
		err := g.DB().Model("email_templates").Where("id", id).Ctx(ctx).Scan(&v)
		return v, err
	}
	fetchContactByEmail = func(ctx context.Context, email string) (entity.Contact, error) {
		var v entity.Contact
		err := g.DB().Model("bm_contacts").Where("email", email).Ctx(ctx).Scan(&v)
		return v, err
	}
	fetchGroupIdByName = func(ctx context.Context, name string) (int, error) {
		v, err := g.DB().Model("bm_contact_groups").Where("name", name).Ctx(ctx).Value("id")
		if err != nil {
			return 0, err
		}
		return v.Int(), nil
	}
	// fetchGroupContact 查 (email, group) 的联系人记录，不存在时返回 nil。故意不缓存：
	// 一批最多 1000 封、可能要发好几分钟，期间刚退订的收件人也必须拦下
	fetchGroupContact = func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
		var v *entity.Contact
		err := g.DB().Model("bm_contacts").Where("email", email).Where("group_id", groupId).Ctx(ctx).Scan(&v)
		return v, err
	}
	baseURLBySender = domains.GetBaseURLBySender
)

// cacheLoad 先在 mu 保护下查缓存，未命中时调用 fetch 并回填；fetch 出错时不缓存
func cacheLoad[K comparable, V any](mu *sync.RWMutex, m *map[K]V, key K, fetch func() (V, error)) (V, error) {
	mu.RLock()
	v, ok := (*m)[key]
	mu.RUnlock()
	if ok {
		return v, nil
	}

	v, err := fetch()
	if err != nil {
		return v, err
	}

	mu.Lock()
	if *m == nil {
		*m = make(map[K]V)
	}
	(*m)[key] = v
	mu.Unlock()
	return v, nil
}

func (c *CacheData) loadApiTemplate(ctx context.Context, id int) (entity.ApiTemplates, error) {
	return cacheLoad(&c.mu, &c.ApiTemplates, id, func() (entity.ApiTemplates, error) {
		return fetchApiTemplate(ctx, id)
	})
}

func (c *CacheData) loadEmailTemplate(ctx context.Context, id int) (entity.EmailTemplate, error) {
	return cacheLoad(&c.mu, &c.EmailTemplates, id, func() (entity.EmailTemplate, error) {
		return fetchEmailTemplate(ctx, id)
	})
}

func (c *CacheData) loadContact(ctx context.Context, email string) (entity.Contact, error) {
	return cacheLoad(&c.mu, &c.Contacts, email, func() (entity.Contact, error) {
		return fetchContactByEmail(ctx, email)
	})
}

// apiContactGroupId 返回 API 模板实际使用的联系人分组：绑定了分组就是它，
// 否则是入队时自动建的 api_group_<id>（找不到为 0）
func (c *CacheData) apiContactGroupId(ctx context.Context, apiTemplate *entity.ApiTemplates) (int, error) {
	if apiTemplate.GroupId > 0 {
		return apiTemplate.GroupId, nil
	}
	return cacheLoad(&c.mu, &c.apiGroupIds, apiTemplate.Id, func() (int, error) {
		return fetchGroupIdByName(ctx, ApiGroupName(apiTemplate.Id))
	})
}

// Worker pool structure
type WorkerPool struct {
	workers int
	jobs    chan ApiMailLog
	wg      sync.WaitGroup
	cache   *CacheData
	//rateLimiter <-chan time.Time
}

// Create a new worker pool
//func NewWorkerPool(workers int, cache *CacheData, ratePerMinute int) *WorkerPool {
//	//interval := time.Minute / time.Duration(ratePerMinute)
//	return &WorkerPool{
//		workers: workers,
//		jobs:    make(chan ApiMailLog, BatchSize),
//		cache:   cache,
//		//rateLimiter: time.Tick(interval), // The interval between each email
//	}
//}

// Start the worker pool
func (p *WorkerPool) Start(ctx context.Context) {
	for i := 0; i < p.workers; i++ {
		p.wg.Add(1)
		go p.worker(ctx)
	}
}

// Worker goroutine
func (p *WorkerPool) worker(ctx context.Context) {
	defer p.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return
		case log, ok := <-p.jobs:
			if !ok {
				return
			}
			p.processMail(ctx, log)
		}
	}
}

// Process a single email
func (p *WorkerPool) processMail(ctx context.Context, log ApiMailLog) {
	ctx, cancel := context.WithTimeout(ctx, SendTimeout*time.Second)
	defer cancel()

	apiTemplate, content, subject, skipReason, err := prepareApiMail(ctx, p.cache, log)
	if err != nil {
		updateLogStatus(ctx, log.Id, StatusFailed, err.Error())
		return
	}
	if skipReason != "" {
		updateLogStatus(ctx, log.Id, StatusFailed, skipReason)
		return
	}
	// 发件人以模板当前绑定的为准，见 groupByTemplateAddresser
	log.Addresser = apiTemplate.Addresser

	// Send email
	err = sendApiMail(ctx, &apiTemplate, subject, content, log)
	if err != nil {
		updateLogStatus(ctx, log.Id, StatusFailed, fmt.Sprintf("Failed to send email: %v", err))
		return
	}

	updateLogStatus(ctx, log.Id, StatusSuccess, "")
}

// prepareApiMail 取一封 API 邮件需要的模板、联系人并渲染正文和标题。
// skipReason 非空表示收件人已在 API 分组退订、这封不能发；err 的文本会直接写进日志表。
func prepareApiMail(ctx context.Context, cache *CacheData, log ApiMailLog) (apiTemplate entity.ApiTemplates, content, subject, skipReason string, err error) {
	apiTemplate, err = cache.loadApiTemplate(ctx, log.ApiId)
	if err != nil {
		return apiTemplate, "", "", "", fmt.Errorf("Failed to get API template: %v", err)
	}
	emailTemplate, err := cache.loadEmailTemplate(ctx, apiTemplate.TemplateId)
	if err != nil {
		return apiTemplate, "", "", "", fmt.Errorf("Failed to get email template: %v", err)
	}

	// 退订以 API 模板的分组为准：原来按邮箱随便取一条联系人记录且不看 active，
	// 已退订的收件人照样收到 API 邮件，退订链接也可能指向收件人的其他分组
	groupId, err := cache.apiContactGroupId(ctx, &apiTemplate)
	if err != nil {
		return apiTemplate, "", "", "", fmt.Errorf("Failed to get API contact group: %v", err)
	}
	var contact entity.Contact
	if groupId > 0 {
		groupContact, err := fetchGroupContact(ctx, log.Recipient, groupId)
		if err != nil {
			return apiTemplate, "", "", "", fmt.Errorf("Failed to check subscription status: %v", err)
		}
		if groupContact != nil {
			if groupContact.Active == 0 {
				return apiTemplate, "", "", unsubscribedSkipReason, nil
			}
			contact = *groupContact
		}
	}
	if contact.Id == 0 {
		// 不在 API 分组里（入队后被移出）时沿用原逻辑：按邮箱取一条联系人记录用于渲染变量
		contact, err = cache.loadContact(ctx, log.Recipient)
		if err != nil {
			return apiTemplate, "", "", "", fmt.Errorf("Failed to get contact info: %v", err)
		}
	}

	// 退订链接的域名跟实际发件人走
	log.Addresser = apiTemplate.Addresser
	content, subject = processMailContentAndSubject(ctx, emailTemplate.Content, apiTemplate.Subject, &apiTemplate, contact, groupId, log)
	return apiTemplate, content, subject, "", nil
}

// lockStore 是队列锁用到的三个原子操作，抽成接口便于单测替换（单测环境没有 Redis）
type lockStore interface {
	// SetNX 仅当 key 不存在时写入并设置过期时间（SET key value NX EX ttl）
	SetNX(ctx context.Context, key, value string, ttlSeconds int64) (bool, error)
	// CompareAndExpire 仅当 key 的值仍是 value 时续期
	CompareAndExpire(ctx context.Context, key, value string, ttlSeconds int64) (bool, error)
	// CompareAndDelete 仅当 key 的值仍是 value 时删除
	CompareAndDelete(ctx context.Context, key, value string) (bool, error)
}

const (
	queueLockRenewScript   = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("EXPIRE", KEYS[1], ARGV[2]) else return 0 end`
	queueLockReleaseScript = `if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end`
)

type redisLockStore struct{}

func (redisLockStore) SetNX(ctx context.Context, key, value string, ttlSeconds int64) (bool, error) {
	v, err := g.Redis().Set(ctx, key, value, gredis.SetOption{
		TTLOption: gredis.TTLOption{EX: &ttlSeconds},
		NX:        true,
	})
	if err != nil {
		return false, err
	}
	// 没抢到时 Redis 回 nil
	return !v.IsNil() && strings.EqualFold(v.String(), "OK"), nil
}

func (redisLockStore) CompareAndExpire(ctx context.Context, key, value string, ttlSeconds int64) (bool, error) {
	v, err := g.Redis().Eval(ctx, queueLockRenewScript, 1, []string{key}, []any{value, ttlSeconds})
	if err != nil {
		return false, err
	}
	return v.Int64() == 1, nil
}

func (redisLockStore) CompareAndDelete(ctx context.Context, key, value string) (bool, error) {
	v, err := g.Redis().Eval(ctx, queueLockReleaseScript, 1, []string{key}, []any{value})
	if err != nil {
		return false, err
	}
	return v.Int64() == 1, nil
}

// apiQueueLockStore 单测里替换成内存实现
var apiQueueLockStore lockStore = redisLockStore{}

// queueLock 是 API 发信队列的互斥锁。原先无条件 SetEX，根本不互斥：上一轮没跑完时下一轮照样开跑，
// 同一批待发日志被并发处理、重复发信，结束时还会把对方的锁删掉。现在 SET NX EX 抢锁，
// 值是本轮随机令牌，续期和释放都先比对令牌。
type queueLock struct {
	store lockStore
	key   string
	token string
	ttl   int64
}

func acquireQueueLock(ctx context.Context, store lockStore, key string, ttlSeconds int64) (*queueLock, bool, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return nil, false, err
	}
	token := hex.EncodeToString(buf)

	ok, err := store.SetNX(ctx, key, token, ttlSeconds)
	if err != nil || !ok {
		return nil, false, err
	}
	return &queueLock{store: store, key: key, token: token, ttl: ttlSeconds}, true, nil
}

func (l *queueLock) renew(ctx context.Context) (bool, error) {
	return l.store.CompareAndExpire(ctx, l.key, l.token, l.ttl)
}

func (l *queueLock) release(ctx context.Context) error {
	_, err := l.store.CompareAndDelete(ctx, l.key, l.token)
	return err
}

// recoverApiQueuePanic 队列跑在 gtimer 回调（gf v1，不 recover）和它派生的协程里，
// 任何 panic 不拦下都会让 core 进程退出
func recoverApiQueuePanic(ctx context.Context, where string) {
	if r := recover(); r != nil {
		g.Log().Errorf(ctx, "%s panic: %v\n%s", where, r, debug.Stack())
	}
}

// Queue processing with distributed lock
func ProcessApiMailQueueWithLock(ctx context.Context) {
	defer recoverApiQueuePanic(ctx, "API mail queue")

	lock, ok, err := acquireQueueLock(ctx, apiQueueLockStore, LockKey, LockTimeout)
	if err != nil {
		g.Log().Error(ctx, "Failed to acquire lock:", err)
		return
	}
	if !ok {
		g.Log().Debug(ctx, "Another instance is processing the API mail queue")
		return
	}

	// Start the goroutine for lease renewal
	stopRenew := make(chan struct{})
	renewDone := make(chan struct{})
	go func() {
		defer close(renewDone)
		defer recoverApiQueuePanic(ctx, "API mail queue lock renewal")
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if renewed, err := lock.renew(ctx); err != nil || !renewed {
					g.Log().Warningf(ctx, "Failed to renew API mail queue lock (renewed=%v): %v", renewed, err)
				}
			case <-stopRenew:
				return
			}
		}
	}()

	defer func() {
		close(stopRenew)
		<-renewDone
		if err := lock.release(ctx); err != nil {
			g.Log().Warning(ctx, "Failed to release API mail queue lock:", err)
		}
	}()

	// Process the email queue
	ProcessApiMailQueue(ctx)
}

// Batch process emails
func ProcessApiMailQueue(ctx context.Context) {
	// 这个超时只限制“开始新批次”的时间窗口；单封邮件的查询各自带超时（见 sendQueuedApiMail），
	// 不能继承它，否则 15 秒后这一批剩下的邮件会因为 ctx 过期全部失败
	fetchCtx, cancel := context.WithTimeout(ctx, QueryTimeout*time.Second)
	defer cancel()

	// Process all pending emails in batches
	lastMaxId := int64(0)
	for {
		// Get a batch of pending emails
		var mailLogs []ApiMailLog
		err := g.DB().Model("api_mail_logs").
			Where("status = ?", StatusPending).
			Where("id > ?", lastMaxId).
			Order("id ASC").
			Limit(BatchSize).
			Ctx(fetchCtx).
			Scan(&mailLogs)

		if err != nil || len(mailLogs) == 0 {
			break
		}

		// Preload data
		cache, err := preloadData(fetchCtx, mailLogs)
		if err != nil {
			g.Log().Error(ctx, "Failed to preload data:", err)
			break
		}

		// Group by the addresser bound to the API template
		groups, failed := groupByTemplateAddresser(ctx, mailLogs, func(apiId int) (entity.ApiTemplates, error) {
			return cache.loadApiTemplate(fetchCtx, apiId)
		})
		for id, reason := range failed {
			updateLogStatus(ctx, id, StatusFailed, reason)
		}

		forEachAddresser(ctx, groups, maxConcurrentAddressers, func(addresser string, logs []ApiMailLog) {
			sendAddresserLogs(ctx, cache, addresser, logs)
		})

		lastMaxId = mailLogs[len(mailLogs)-1].Id
		if len(mailLogs) < BatchSize {
			break
		}
	}
}

// groupByTemplateAddresser 按 API 模板当前绑定的发件人给待发日志分组。
// 队列里的 addresser 来自调用方请求，旧版本不校验，直接拿它建 SMTP 会话就能冒用服务器上任意邮箱，
// 所以一律换成模板绑定的发件人；查不到模板的日志放进 failed（日志 id -> 失败原因）。
func groupByTemplateAddresser(ctx context.Context, logs []ApiMailLog, templateOf func(apiId int) (entity.ApiTemplates, error)) (map[string][]ApiMailLog, map[int64]string) {
	groups := make(map[string][]ApiMailLog)
	failed := make(map[int64]string)
	for _, log := range logs {
		tpl, err := templateOf(log.ApiId)
		if err != nil {
			failed[log.Id] = "Failed to get API template: " + err.Error()
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(log.Addresser), strings.TrimSpace(tpl.Addresser)) {
			g.Log().Warningf(ctx, "API mail log %d: queued addresser %q differs from API %d addresser %q, using the latter",
				log.Id, log.Addresser, tpl.Id, tpl.Addresser)
		}
		log.Addresser = tpl.Addresser
		groups[log.Addresser] = append(groups[log.Addresser], log)
	}
	return groups, failed
}

// forEachAddresser 并发处理各发件人分组，同一时刻最多 limit 个分组在跑。
// 原来每个发件人都无条件起 1+5 个协程、建 5 个 SMTP 会话，发件人一多协程数和连接数就失控。
func forEachAddresser(ctx context.Context, groups map[string][]ApiMailLog, limit int, fn func(addresser string, logs []ApiMailLog)) {
	if limit < 1 {
		limit = 1
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for addresser, logs := range groups {
		sem <- struct{}{}
		wg.Add(1)
		go func(addresser string, logs []ApiMailLog) {
			defer wg.Done()
			defer func() { <-sem }()
			defer recoverApiQueuePanic(ctx, "API mail addresser "+addresser)
			fn(addresser, logs)
		}(addresser, logs)
	}
	wg.Wait()
}

// splitBatches 把 logs 尽量均匀地切成不超过 n 份，不产生空批次
func splitBatches(logs []ApiMailLog, n int) [][]ApiMailLog {
	if len(logs) == 0 || n < 1 {
		return nil
	}
	if n > len(logs) {
		n = len(logs)
	}
	size := (len(logs) + n - 1) / n
	batches := make([][]ApiMailLog, 0, n)
	for start := 0; start < len(logs); start += size {
		end := start + size
		if end > len(logs) {
			end = len(logs)
		}
		batches = append(batches, logs[start:end])
	}
	return batches
}

// sendAddresserLogs 同一个发件人开若干个 SMTP 会话并行发送（会话数 = 批次数 <= maxSendersPerAddresser）
func sendAddresserLogs(ctx context.Context, cache *CacheData, addresser string, logs []ApiMailLog) {
	batches := splitBatches(logs, maxSendersPerAddresser)

	senders := make([]*mail_service.EmailSender, 0, len(batches))
	defer func() {
		for _, sender := range senders {
			sender.Close()
		}
	}()
	for range batches {
		sender, err := mail_service.NewEmailSenderWithLocal(addresser)
		if err != nil {
			g.Log().Errorf(ctx, "Failed to create sender for %s: %v", addresser, err)
			for _, log := range logs {
				updateLogStatus(ctx, log.Id, StatusFailed, "Failed to create sender: "+err.Error())
			}
			return
		}
		senders = append(senders, sender)
	}

	var wg sync.WaitGroup
	for i, batch := range batches {
		wg.Add(1)
		go func(batch []ApiMailLog, sender *mail_service.EmailSender) {
			defer wg.Done()
			defer recoverApiQueuePanic(ctx, "API mail sender "+addresser)
			for _, log := range batch {
				sendQueuedApiMail(ctx, cache, log, sender)
			}
		}(batch, senders[i])
	}
	wg.Wait()
}

// sendQueuedApiMail 发送一封排队中的 API 邮件并写回状态；单封出错（包括 panic）只影响这一封
func sendQueuedApiMail(ctx context.Context, cache *CacheData, log ApiMailLog, sender *mail_service.EmailSender) {
	defer func() {
		if r := recover(); r != nil {
			g.Log().Errorf(ctx, "panic while sending API mail log %d: %v\n%s", log.Id, r, debug.Stack())
			updateLogStatus(ctx, log.Id, StatusFailed, fmt.Sprintf("Internal error: %v", r))
		}
	}()

	mailCtx, cancel := context.WithTimeout(ctx, SendTimeout*time.Second)
	defer cancel()

	apiTemplate, content, subject, skipReason, err := prepareApiMail(mailCtx, cache, log)
	if err != nil {
		updateLogStatus(ctx, log.Id, StatusFailed, err.Error())
		return
	}
	if skipReason != "" {
		g.Log().Infof(ctx, "API mail log %d to %s not sent: %s", log.Id, log.Recipient, skipReason)
		updateLogStatus(ctx, log.Id, StatusFailed, skipReason)
		return
	}

	if err = sendApiMailWithSender(ctx, &apiTemplate, subject, content, log, sender); err != nil {
		updateLogStatus(ctx, log.Id, StatusFailed, "Failed to send email: "+err.Error())
		return
	}
	updateLogStatus(ctx, log.Id, StatusSuccess, "")
}

// Use the sender that has been created
func sendApiMailWithSender(ctx context.Context, apiTemplate *entity.ApiTemplates, subject string, content string, log ApiMailLog, sender *mail_service.EmailSender) error {
	// generate message ID
	messageId := "<" + log.MessageId + ">"
	baseURL := domains.GetBaseURLBySender(log.Addresser)
	apiTemplate_id := apiTemplate.Id + 1000000000
	mailTracker := maillog_stat.NewMailTracker(content, apiTemplate_id, messageId, log.Recipient, baseURL)
	if apiTemplate.TrackOpen == 1 {
		mailTracker.AppendTrackingPixel()
	}
	if apiTemplate.TrackClick == 1 {
		mailTracker.TrackLinks()
	}
	content = mailTracker.GetHTML()

	message := mail_service.NewMessage(subject, content)
	message.SetMessageID(messageId)
	if apiTemplate.FullName != "" {
		message.SetRealName(apiTemplate.FullName)
	}

	if err := sender.Send(message, []string{log.Recipient}); err != nil {
		return err
	}
	return nil
}

func preloadData(ctx context.Context, logs []ApiMailLog) (*CacheData, error) {
	// Collect all necessary IDs
	apiIds := make([]int, 0, len(logs))
	recipientEmails := make([]string, 0, len(logs))
	for _, log := range logs {
		apiIds = append(apiIds, log.ApiId)
		recipientEmails = append(recipientEmails, log.Recipient)
	}
	// Batch query API templates
	var apiTemplates []entity.ApiTemplates
	err := g.DB().Model("api_templates").
		WhereIn("id", apiIds).
		Ctx(ctx).
		Scan(&apiTemplates)
	if err != nil {
		return nil, fmt.Errorf("failed to load API templates: %v", err)
	}
	// Collect template IDs
	templateIds := make([]int, 0, len(apiTemplates))
	for _, t := range apiTemplates {
		templateIds = append(templateIds, t.TemplateId)
	}
	// Batch query email templates
	var emailTemplates []entity.EmailTemplate
	err = g.DB().Model("email_templates").
		WhereIn("id", templateIds).
		Ctx(ctx).
		Scan(&emailTemplates)
	if err != nil {
		return nil, fmt.Errorf("failed to load email templates: %v", err)
	}
	// Batch query contacts
	var contacts []entity.Contact
	err = g.DB().Model("bm_contacts").
		WhereIn("email", recipientEmails).
		Ctx(ctx).
		Scan(&contacts)
	if err != nil {
		return nil, fmt.Errorf("failed to load contacts: %v", err)
	}
	// Build cache
	cache := &CacheData{
		ApiTemplates:   make(map[int]entity.ApiTemplates),
		EmailTemplates: make(map[int]entity.EmailTemplate),
		Contacts:       make(map[string]entity.Contact),
	}

	for _, t := range apiTemplates {
		cache.ApiTemplates[t.Id] = t
	}
	for _, t := range emailTemplates {
		cache.EmailTemplates[t.Id] = t
	}
	for _, c := range contacts {
		cache.Contacts[c.Email] = c
	}

	return cache, nil
}

// send email
func sendApiMail(ctx context.Context, apiTemplate *entity.ApiTemplates, subject string, content string, log ApiMailLog) error {

	// create email sender
	sender, err := mail_service.NewEmailSenderWithLocal(log.Addresser)
	if err != nil {
		updateLogStatus(ctx, log.Id, 3, err.Error())
		return err
	}
	defer sender.Close()

	// generate message ID
	messageId := "<" + log.MessageId + ">"

	// add 1 billion to prevent conflict with marketing task id
	baseURL := domains.GetBaseURLBySender(log.Addresser)
	apiTemplate_id := apiTemplate.Id + 1000000000
	mailTracker := maillog_stat.NewMailTracker(content, apiTemplate_id, messageId, log.Recipient, baseURL)
	mailTracker.TrackLinks()
	mailTracker.AppendTrackingPixel()
	content = mailTracker.GetHTML()

	// create email message
	message := mail_service.NewMessage(subject, content)
	message.SetMessageID(messageId)

	// set sender display name
	if apiTemplate.FullName != "" {
		message.SetRealName(apiTemplate.FullName)
	}
	// send email

	err = sender.Send(message, []string{log.Recipient})
	if err != nil {
		errorMessage := public.LangCtx(ctx, "Failed to send email: {}", err.Error())
		updateLogStatus(ctx, log.Id, 3, errorMessage)
		return err
	}
	updateLogStatus(ctx, log.Id, 2, "")
	return nil
}

// updateLogStatus 写回发送结果；是变量以便单测替换（单测环境没有数据库）
var updateLogStatus = func(ctx context.Context, id int64, status int, errorMsg string) {
	_, err := g.DB().Model("api_mail_logs").
		Where("id", id).
		Update(g.Map{
			"status":        status,
			"error_message": errorMsg,
			"send_time":     time.Now().Unix(),
		})
	if err != nil {
		g.Log().Error(ctx, "Failed to update mail log status:", err)
	}
}

// process mail content and subject
// groupId 是 API 模板的联系人分组（见 apiContactGroupId），退订令牌固定指向它，而不是渲染用的那条联系人记录所在的分组
func processMailContentAndSubject(ctx context.Context, content, subject string, apiTemplate *entity.ApiTemplates, contact entity.Contact, groupId int, log ApiMailLog) (string, string) {
	// unsubscribe link processing

	apiAttribs := make(map[string]interface{})
	if log.Attribs != nil {
		for k, v := range log.Attribs {
			apiAttribs[k] = v
		}
	}

	if apiTemplate.Unsubscribe == 1 {
		if !strings.Contains(content, "__UNSUBSCRIBE_URL__") && !strings.Contains(content, "{{ UnsubscribeURL . }}") {
			content = public.AddUnsubscribeButton(content)
		}

		domain := baseURLBySender(log.Addresser)

		jwtToken, _ := GenerateUnsubscribeJWT(log.Recipient, apiTemplate.TemplateId, apiTemplate.Id, groupId)
		var unsubscribeJumpURL string
		if groupId > 0 {
			unsubscribeJumpURL = fmt.Sprintf("%s/unsubscribe_new.html?jwt=%s",
				domain, jwtToken)

		} else {
			unsubscribeURL := fmt.Sprintf("%s/api/unsubscribe", domain)
			groupURL := fmt.Sprintf("%s/api/unsubscribe/user_group", domain)
			unsubscribeJumpURL = fmt.Sprintf("%s/unsubscribe.html?jwt=%s&email=%s&url_type=%s&url_unsubscribe=%s", domain, jwtToken, log.Recipient, groupURL, unsubscribeURL)
		}

		if contact.Id > 0 {
			engine := GetTemplateEngine()
			renderedContent, err := engine.RenderEmailTemplateWithAPI(ctx, content, &contact, nil, unsubscribeJumpURL, apiAttribs)
			if err == nil {
				content = renderedContent
			}
			renderedSubject, err := engine.RenderEmailTemplateWithAPI(ctx, subject, &contact, nil, unsubscribeJumpURL, apiAttribs)
			if err == nil {
				subject = renderedSubject
			}
		} else {
			content = strings.ReplaceAll(content, "{{ UnsubscribeURL . }}", unsubscribeJumpURL)
		}
	} else if contact.Id > 0 {
		engine := GetTemplateEngine()
		renderedContent, err := engine.RenderEmailTemplateWithAPI(ctx, content, &contact, nil, "", apiAttribs)
		if err == nil {
			content = renderedContent
		}
		renderedSubject, err := engine.RenderEmailTemplateWithAPI(ctx, subject, &contact, nil, "", apiAttribs)
		if err == nil {
			subject = renderedSubject
		}
	}
	return content, subject
}
