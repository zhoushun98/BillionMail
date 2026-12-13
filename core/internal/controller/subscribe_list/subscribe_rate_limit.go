package subscribe_list

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gogf/gf/v2/frame/g"
)

// 公开订阅接口的限流。以前没有任何频率限制，可以对任意地址无限轰炸确认信/欢迎信，
// 用的还是本站的 noreply 发信域名。
const (
	// submitLimitPerIP 同一来源每小时最多提交多少次
	submitLimitPerIP  = 30
	submitLimitWindow = time.Hour

	// mailLimitPerAddress 同一「邮箱+分组」24 小时内最多发多少封确认信/欢迎信
	mailLimitPerAddress = 3
	mailLimitWindow     = 24 * time.Hour
)

// rateCounter 给 key 计数并返回当前窗口内的累计次数，测试时替换成内存实现。
var rateCounter = redisWindowCounter

// windowCounterScript 把 INCR 和 EXPIRE 放在一次原子操作里：分两步做时 EXPIRE 失败
// 会留下永不过期的计数器，把这个来源永久挡在外面。
const windowCounterScript = `
local n = redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then
	redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return n
`

func redisWindowCounter(ctx context.Context, key string, window time.Duration) (int64, error) {
	v, err := g.Redis().Eval(ctx, windowCounterScript, 1, []string{key}, []interface{}{int64(window / time.Second)})
	if err != nil {
		return 0, err
	}

	return v.Int64(), nil
}

// clientIPBucket 把来源 IP 归到限流桶：IPv4 按单个地址；IPv6 按 /64，因为一个用户通常
// 就分到整个 /64，按单个地址计数等于不限流；解析不了的统一算一个桶。
func clientIPBucket(ip string) string {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "unknown"
	}

	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}

	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// allowSubmitFromIP 记一次来自 ip 的提交，返回是否仍在限额内。计数失败时不放行。
func allowSubmitFromIP(ctx context.Context, ip string) (bool, error) {
	n, err := rateCounter(ctx, "subscribe:rl:ip:"+clientIPBucket(ip), submitLimitWindow)
	if err != nil {
		return false, err
	}

	return n <= submitLimitPerIP, nil
}

// allowSubscribeMail 发确认信/欢迎信前记一次，返回是否仍在限额内。计数失败时不放行。
// 邮箱按小写计数，大小写变体算同一个地址。
func allowSubscribeMail(ctx context.Context, email string, groupId int) (bool, error) {
	key := fmt.Sprintf("subscribe:rl:mail:%d:%s", groupId, strings.ToLower(email))

	n, err := rateCounter(ctx, key, mailLimitWindow)
	if err != nil {
		return false, err
	}

	return n <= mailLimitPerAddress, nil
}
