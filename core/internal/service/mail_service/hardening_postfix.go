package mail_service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Postfix 加固（core 启动后及定期执行，幂等）：
//
//  1. 发信人绑定：登录用户只能用自己的地址（或指向自己的别名）作信封发件人。
//  2. 别名查表改为等值比较：镜像生成的查表用 LIKE，收件地址里的 _ 和 % 会被当成通配符，
//     norepl_@example.com 能投进 noreply@example.com 的邮箱。
//  3. 关闭 VRFY。
//  4. 25 端口只对 Docker 内网和本机提供 SMTP AUTH，外部客户端登录发信用 465 / 587。
//
// main.cf / master.cf 是单文件挂载进 postfix 容器的，postconf -e 写临时文件再 rename 会失败（EBUSY），
// 所以先复制到容器内的临时目录，用 postconf -c 改副本、核对无误后再原地写回（cat >）。

const (
	// SenderLoginMapsFile、VirtualAliasMapsExactFile 是 core 管理的两个 pgsql 查表配置，
	// 由 relay 包和中继用的查表配置一起生成、随 .env 的数据库账号同步
	SenderLoginMapsFile       = "pgsql_sender_login_maps.cf"
	VirtualAliasMapsExactFile = "pgsql_virtual_alias_maps_exact.cf"

	// SenderLoginMapsQuery：地址 → 可以用它发信的登录名。邮箱只属于自己；别名属于它指向的邮箱；
	// catch-all 别名（@domain）不授予发信权，否则它指向的邮箱能冒用整个域的任意地址。
	SenderLoginMapsQuery = "SELECT username FROM mailbox WHERE username = '%s' AND active = 1 UNION SELECT goto FROM alias WHERE address = '%s' AND left(address, 1) <> '@' AND active = 1"

	// VirtualAliasMapsExactQuery 与 postfix 镜像生成的 pgsql_virtual_alias_maps.cf 相同，只是把 like 换成 =
	VirtualAliasMapsExactQuery = "(select username from mailbox where username = '%s' and active = 1 limit 1) union (select goto from alias where address = '%s' and active = 1 limit 1)"

	// virtualAliasMapsLikeFile 是 postfix 镜像每次启动都会重新生成的 LIKE 版查表
	virtualAliasMapsLikeFile = "pgsql_virtual_alias_maps.cf"

	// port25EhloMapFile 是 25 端口的 EHLO 关键字屏蔽表（见 port25EhloMapContent）
	port25EhloMapFile = "smtpd_port25_ehlo_keywords.cidr"

	postfixSQLDirInContainer  = "/etc/postfix/sql"
	postfixConfDirInContainer = "/etc/postfix/conf"
	postfixLiveMainCf         = "/etc/postfix/main.cf"
	postfixLiveMasterCf       = "/etc/postfix/master.cf"

	paramSenderLoginMaps    = "smtpd_sender_login_maps"
	paramSenderRestrictions = "smtpd_sender_restrictions"
	paramVirtualAliasMaps   = "virtual_alias_maps"
	paramDisableVRFY        = "disable_vrfy_command"

	// smtp/inet 是 master.cf 里监听 25 端口的服务。
	//
	// 用 smtpd_discard_ehlo_keyword_address_maps 而不是 smtpd_sasl_exceptions_networks：后者只是
	// 不在 EHLO 里宣告 AUTH，客户端直接发 AUTH 命令照样受理（Postfix 源码注明是为了向后兼容）；
	// 前者屏蔽 AUTH 关键字后，AUTH 命令会被 503 拒绝。
	port25Service       = "smtp/inet"
	paramPort25EhloMaps = port25Service + "/smtpd_discard_ehlo_keyword_address_maps"

	senderLoginMismatchRestriction = "reject_authenticated_sender_login_mismatch"

	stagingDirTemplate = "/tmp/billionmail-hardening.XXXXXX"

	// 单条容器内命令的超时：docker exec 卡住时不能把定时任务永远挂住
	hardeningCommandTimeout = 30 * time.Second
)

var (
	wantSenderLoginMaps = "pgsql:" + postfixSQLDirInContainer + "/" + SenderLoginMapsFile
	likeAliasMapsPath   = postfixSQLDirInContainer + "/" + virtualAliasMapsLikeFile
	exactAliasMapsPath  = postfixSQLDirInContainer + "/" + VirtualAliasMapsExactFile
	wantPort25EhloMaps  = "cidr:" + postfixConfDirInContainer + "/" + port25EhloMapFile

	hardenedMainParams = []string{paramSenderLoginMaps, paramSenderRestrictions, paramVirtualAliasMaps, paramDisableVRFY}

	stagingDirPattern = regexp.MustCompile(`^/tmp/billionmail-hardening\.[A-Za-z0-9]{6}$`)

	// 要写进配置的参数名用严格的格式校验
	mainParamNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	masterParamNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*/[a-z]+/[a-z][a-z0-9_]*$`)

	// 解析 postconf 输出时放宽：master.cf 的服务名可以是 127.0.0.1:10025 这样的形式
	postconfNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:\[\]-]+(/[a-z]+/[A-Za-z0-9_]+)?$`)
)

// execFunc 在某个容器里执行一条命令。err 只表示“没能执行”，命令自己的失败看 exitCode。
type execFunc func(ctx context.Context, argv ...string) (output string, exitCode int, err error)

// runOK 执行命令并要求退出码为 0
func runOK(ctx context.Context, run execFunc, argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, hardeningCommandTimeout)
	defer cancel()

	out, code, err := run(ctx, argv...)
	if err != nil {
		return out, fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
	}
	if code != 0 {
		return out, fmt.Errorf("%s: exit code %d: %s", strings.Join(argv, " "), code, strings.TrimSpace(out))
	}
	return out, nil
}

// postfixSetting 是一项要改的参数。master.cf 的参数名形如 smtp/inet/name。
type postfixSetting struct {
	Name  string
	Value string
	Old   string
}

// postfixHardeningInput 是计算加固方案的输入。*Issue 为空表示对应的前置条件已就绪，
// 非空则是不能做这一项的原因（对应的项跳过，其余照常）。
type postfixHardeningInput struct {
	Main   map[string]string // main.cf 当前取值（postconf）
	Master map[string]string // master.cf 当前的 -o 覆盖（postconf -P）

	SenderLoginMapsIssue string // 发信人绑定查表不可用的原因
	AliasMapsExactIssue  string // 等值别名查表不可用的原因
	Port25Issue          string // 25 端口 AUTH 限制不能做的原因
}

type postfixHardeningPlan struct {
	Main    []postfixSetting
	Master  []postfixSetting
	Skipped []string // 没做的项和原因
}

func (p postfixHardeningPlan) empty() bool {
	return len(p.Main) == 0 && len(p.Master) == 0
}

// computePostfixHardening 比较当前配置和目标配置，得出要改的项。纯函数，已加固时返回空方案。
func computePostfixHardening(in postfixHardeningInput) postfixHardeningPlan {
	var plan postfixHardeningPlan

	changeMain := func(name, want string) {
		if old := in.Main[name]; strings.TrimSpace(old) != want {
			plan.Main = append(plan.Main, postfixSetting{Name: name, Value: want, Old: old})
		}
	}

	// 发信人绑定：查表和限制项必须一起生效，查表不可用时两项都不动。
	// （只有限制项没有查表时 Postfix 不做检查；查表引用了打不开的文件则认证发信全部 451。）
	loginMaps := withSenderLoginMaps(in.Main[paramSenderLoginMaps])
	restrictions := withSenderLoginMismatch(in.Main[paramSenderRestrictions])
	if loginMaps != strings.TrimSpace(in.Main[paramSenderLoginMaps]) || restrictions != strings.TrimSpace(in.Main[paramSenderRestrictions]) {
		if in.SenderLoginMapsIssue == "" {
			changeMain(paramSenderLoginMaps, loginMaps)
			changeMain(paramSenderRestrictions, restrictions)
		} else {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s / %s: %s", paramSenderLoginMaps, paramSenderRestrictions, in.SenderLoginMapsIssue))
		}
	}

	if aliasMaps := withExactAliasMaps(in.Main[paramVirtualAliasMaps]); aliasMaps != strings.TrimSpace(in.Main[paramVirtualAliasMaps]) {
		if in.AliasMapsExactIssue == "" {
			changeMain(paramVirtualAliasMaps, aliasMaps)
		} else {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", paramVirtualAliasMaps, in.AliasMapsExactIssue))
		}
	}

	// Postfix 的布尔值不区分大小写
	if !strings.EqualFold(strings.TrimSpace(in.Main[paramDisableVRFY]), "yes") {
		changeMain(paramDisableVRFY, "yes")
	}

	if old := in.Master[paramPort25EhloMaps]; strings.TrimSpace(old) != wantPort25EhloMaps {
		if in.Port25Issue == "" {
			plan.Master = append(plan.Master, postfixSetting{Name: paramPort25EhloMaps, Value: wantPort25EhloMaps, Old: old})
		} else {
			plan.Skipped = append(plan.Skipped, fmt.Sprintf("%s: %s", paramPort25EhloMaps, in.Port25Issue))
		}
	}

	return plan
}

// withSenderLoginMaps 确保发信人绑定查表在列表里；管理员自己加的其他查表保留在后面
func withSenderLoginMaps(current string) string {
	current = strings.TrimSpace(current)
	for _, item := range splitPostfixList(current) {
		if item == wantSenderLoginMaps {
			return current
		}
	}
	if current == "" {
		return wantSenderLoginMaps
	}
	return wantSenderLoginMaps + ", " + current
}

// withSenderLoginMismatch 确保 reject_authenticated_sender_login_mismatch 排在限制列表最前面。
// 排在它前面的 permit_* 一旦命中，后面的检查就不执行了，所以已存在但不在最前时也要挪到最前。
func withSenderLoginMismatch(current string) string {
	current = strings.TrimSpace(current)
	items := splitPostfixList(current)
	if len(items) > 0 && strings.EqualFold(items[0], senderLoginMismatchRestriction) {
		return current
	}

	present := false
	rest := make([]string, 0, len(items))
	for _, item := range items {
		if strings.EqualFold(item, senderLoginMismatchRestriction) {
			present = true
			continue
		}
		rest = append(rest, item)
	}

	switch {
	case current == "":
		return senderLoginMismatchRestriction
	case !present:
		// 原有内容原样保留（限制项和它的参数之间可能只用空格分隔）
		return senderLoginMismatchRestriction + ", " + current
	default:
		return strings.Join(append([]string{senderLoginMismatchRestriction}, rest...), ", ")
	}
}

// withExactAliasMaps 把 virtual_alias_maps 里 LIKE 版的别名查表换成等值版，其他项和顺序不变
func withExactAliasMaps(current string) string {
	current = strings.TrimSpace(current)
	items := splitPostfixList(current)

	isLike := func(item string) bool { return strings.HasSuffix(item, ":"+likeAliasMapsPath) }
	isExact := func(item string) bool { return strings.HasSuffix(item, ":"+exactAliasMapsPath) }

	hasLike, hasExact := false, false
	for _, item := range items {
		hasLike = hasLike || isLike(item)
		hasExact = hasExact || isExact(item)
	}
	if !hasLike {
		return current
	}

	out := make([]string, 0, len(items))
	for _, item := range items {
		if !isLike(item) {
			out = append(out, item)
			continue
		}
		// 等值版已经在列表里时，LIKE 版直接去掉；否则原位替换（保留 pgsql: / proxy:pgsql: 前缀）
		if !hasExact {
			out = append(out, strings.TrimSuffix(item, likeAliasMapsPath)+exactAliasMapsPath)
			hasExact = true
		}
	}
	return strings.Join(out, ", ")
}

// splitPostfixList 按 Postfix 的规则把列表值拆成项：逗号和空白都是分隔符，花括号里的内容算一项
func splitPostfixList(value string) []string {
	var (
		items []string
		cur   strings.Builder
		depth int
	)
	flush := func() {
		if cur.Len() > 0 {
			items = append(items, cur.String())
			cur.Reset()
		}
	}

	for _, r := range value {
		switch {
		case r == '{':
			depth++
			cur.WriteRune(r)
		case r == '}':
			if depth > 0 {
				depth--
			}
			cur.WriteRune(r)
		case depth == 0 && (r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()

	return items
}

// parsePostconfOutput 解析 postconf 输出的 "name = value" 行。
// 容器里执行命令时 stdout 和 stderr 是拼在一起返回的，postconf 的告警行（"postconf: warning: ..."）要跳过。
func parsePostconfOutput(out string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "postconf:") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if !postconfNamePattern.MatchString(name) {
			continue
		}
		values[name] = strings.TrimSpace(value)
	}
	return values
}

// port25ServiceIsSmtpd 判断 "postconf -M smtp/inet" 的输出里，25 端口的服务是不是直接由 smtpd 提供。
// 换成 postscreen 之类的部署里，-o 加在 smtp/inet 上不起作用，这一项要跳过。
func port25ServiceIsSmtpd(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 8 && fields[0] == "smtp" && fields[1] == "inet" {
			return fields[7] == "smtpd"
		}
	}
	return false
}

// port25EhloMapContent 生成 25 端口的 EHLO 关键字屏蔽表（cidr 表，按顺序匹配，第一条命中的生效）。
// 结果里的 auth 表示对这个来源屏蔽 AUTH；silent-discard 只是让 Postfix 不为此逐条记日志。
// 注释用英文：这个文件由 Postfix 解析，只放 ASCII 最稳妥。
func port25EhloMapContent(n internalNetwork) string {
	var b strings.Builder
	b.WriteString("# Managed by BillionMail core (mail protocol hardening). Do not edit or delete this file:\n")
	b.WriteString("# master.cf (service smtp/inet) refers to it via smtpd_discard_ehlo_keyword_address_maps,\n")
	b.WriteString("# and port 25 cannot answer EHLO while it is missing.\n")
	b.WriteString("#\n")
	b.WriteString("# Port 25 offers SMTP AUTH only to the internal Docker network (Webmail, core) and to\n")
	b.WriteString("# localhost. Everyone else gets no AUTH announcement and \"503 authentication not enabled\"\n")
	b.WriteString("# for the AUTH command; external clients submit mail on port 465 or 587.\n")
	b.WriteString("# The Docker gateway counts as external: connections the host forwards through\n")
	b.WriteString("# docker-proxy (external IPv6, host loopback) all appear to come from it.\n")
	b.WriteString("# First match wins.\n")
	fmt.Fprintf(&b, "%s\tsilent-discard,auth\n", n.Gateway)
	fmt.Fprintf(&b, "%s\tsilent-discard\n", n.Prefix)
	b.WriteString("127.0.0.0/8\tsilent-discard\n")
	b.WriteString("::1\tsilent-discard\n")
	b.WriteString("0.0.0.0/0\tsilent-discard,auth\n")
	b.WriteString("::/0\tsilent-discard,auth\n")
	return b.String()
}

// writeFileIfChanged 让文件内容等于 content：内容相同不动，不同则先写临时文件再 rename（读的一方不会看到半个文件）
func writeFileIfChanged(path, content string, perm os.FileMode) (changed bool, err error) {
	if current, readErr := os.ReadFile(path); readErr == nil && string(current) == content {
		return false, nil
	}

	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, err
	}

	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, []byte(content), perm); err != nil {
		return false, err
	}
	// WriteFile 的权限受 umask 影响，而 Postfix / Dovecot 要能读到
	if err = os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	if err = os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// postmapQuery 在 postfix 容器里查一次表。postmap -q 找不到键时退出码也是 1，
// 所以用“退出码 1 且没有任何输出”表示没找到，其余非 0 或带 warning / fatal 的输出都算查表失败。
func postmapQuery(ctx context.Context, run execFunc, key, table string) (result string, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, hardeningCommandTimeout)
	defer cancel()

	out, code, err := run(ctx, "postmap", "-q", key, table)
	if err != nil {
		return "", false, fmt.Errorf("postmap -q %s %s: %w", key, table, err)
	}

	out = strings.TrimSpace(out)
	if strings.Contains(out, "warning:") || strings.Contains(out, "fatal:") || strings.Contains(out, "error:") {
		return "", false, fmt.Errorf("postmap -q %s %s: %s", key, table, out)
	}
	switch {
	case code == 0:
		return out, true, nil
	case code == 1 && out == "":
		return "", false, nil
	default:
		return "", false, fmt.Errorf("postmap -q %s %s: exit code %d: %s", key, table, code, out)
	}
}

// ehloResultDiscardsAuth 判断屏蔽表的查询结果里有没有 auth
func ehloResultDiscardsAuth(result string) bool {
	for _, word := range splitPostfixList(result) {
		if strings.EqualFold(word, "auth") {
			return true
		}
	}
	return false
}

// postfixHardener 执行 Postfix 加固。依赖都通过字段注入，便于测试。
type postfixHardener struct {
	run     execFunc         // 在 postfix 容器里执行命令
	sqlDir  string           // core 视角的 conf/postfix/sql
	confDir string           // core 视角的 conf/postfix/conf
	network *internalNetwork // nil 表示内网信息不可用，networkIssue 是原因

	networkIssue string

	// probe 从 core 连内网 postfix 的 25 端口，确认它正常应答且仍向内网提供 AUTH。
	// 改动前用它确认基线正常，改动后用它确认没有把 Webmail 和 core 自己挡在外面。
	probe func(ctx context.Context) error
	// settle 是 reload 之后、自检之前的等待时间：旧的 smtpd 进程要过一会儿才退出
	settle time.Duration
}

// postfixHardeningResult 汇报一次加固做了什么
type postfixHardeningResult struct {
	Changed  []postfixSetting
	Skipped  []string
	Reloaded bool // 这一次有没有成功 reload 过 postfix
}

// errRolledBack 表示改动已写入、但改动后的自检没通过，配置已恢复原样
var errRolledBack = errors.New("postfix hardening was rolled back")

type postfixState struct {
	main        map[string]string
	master      map[string]string
	port25Smtpd bool
}

func (h *postfixHardener) readState(ctx context.Context, configDir string) (postfixState, error) {
	var st postfixState

	base := []string{"postconf"}
	if configDir != "" {
		base = append(base, "-c", configDir)
	}
	argv := func(args ...string) []string { return append(append([]string(nil), base...), args...) }

	out, err := runOK(ctx, h.run, argv(hardenedMainParams...)...)
	if err != nil {
		return st, err
	}
	st.main = parsePostconfOutput(out)
	for _, name := range hardenedMainParams {
		if _, ok := st.main[name]; !ok {
			return st, fmt.Errorf("postconf did not report %s", name)
		}
	}

	if out, err = runOK(ctx, h.run, argv("-P")...); err != nil {
		return st, err
	}
	st.master = parsePostconfOutput(out)

	if out, err = runOK(ctx, h.run, argv("-M", port25Service)...); err != nil {
		return st, err
	}
	st.port25Smtpd = port25ServiceIsSmtpd(out)

	return st, nil
}

// lookupIssue 检查 core 管理的 pgsql 查表配置：文件存在，而且在 postfix 容器里真的能查（数据库账号正确、SQL 能执行）。
// main.cf 引用了打不开或查不了的表，对应的收信 / 发信会全部 451，所以不可用时宁可不切换。
func (h *postfixHardener) lookupIssue(ctx context.Context, fileName string) string {
	if _, err := os.Stat(filepath.Join(h.sqlDir, fileName)); err != nil {
		return fmt.Sprintf("%s is not available yet: %v", fileName, err)
	}

	table := "pgsql:" + postfixSQLDirInContainer + "/" + fileName
	if _, _, err := postmapQuery(ctx, h.run, "billionmail-hardening-probe@invalid.invalid", table); err != nil {
		return fmt.Sprintf("%s does not work: %v", fileName, err)
	}
	return ""
}

// syncPort25Map 让屏蔽表文件的内容与当前内网一致
func (h *postfixHardener) syncPort25Map() (changed bool, err error) {
	if h.network == nil {
		return false, nil
	}
	return writeFileIfChanged(filepath.Join(h.confDir, port25EhloMapFile), port25EhloMapContent(*h.network), 0644)
}

// port25Issue 检查 25 端口这一项的前置条件：服务形态、屏蔽表文件，以及屏蔽表在 postfix 容器里的实际查询结果
func (h *postfixHardener) port25Issue(ctx context.Context, st postfixState) string {
	if h.network == nil {
		return "internal network is unknown: " + h.networkIssue
	}
	if !st.port25Smtpd {
		return "service " + port25Service + " is not served by smtpd directly"
	}
	if _, err := os.Stat(filepath.Join(h.confDir, port25EhloMapFile)); err != nil {
		return fmt.Sprintf("%s is not available: %v", port25EhloMapFile, err)
	}

	checks := []struct {
		addr        string
		discardAuth bool
	}{
		{h.network.Self.String(), false},   // core 自己：必须保留 AUTH
		{h.network.Gateway.String(), true}, // 网关：按外部处理
		{"127.0.0.1", false},               // 本机
		{"192.0.2.1", true},                // 外部 IPv4（文档专用地址）
		{"2001:db8::1", true},              // 外部 IPv6（文档专用地址）
	}
	for _, c := range checks {
		result, found, err := postmapQuery(ctx, h.run, c.addr, wantPort25EhloMaps)
		if err != nil {
			return err.Error()
		}
		if !found || ehloResultDiscardsAuth(result) != c.discardAuth {
			return fmt.Sprintf("%s gives an unexpected result for %s: %q", port25EhloMapFile, c.addr, result)
		}
	}
	return ""
}

// harden 检查并补齐 Postfix 加固。已加固时只读配置，不写、不 reload。
func (h *postfixHardener) harden(ctx context.Context) (postfixHardeningResult, error) {
	var res postfixHardeningResult

	mapChanged, err := h.syncPort25Map()
	if err != nil {
		// 写不了屏蔽表不影响其他项；25 端口那一项会在前置检查里报出原因
		res.Skipped = append(res.Skipped, fmt.Sprintf("%s: %v", port25EhloMapFile, err))
	}

	st, err := h.readState(ctx, "")
	if err != nil {
		return res, err
	}

	// master.cf 已经在用屏蔽表、而表的内容刚被改写时（内网网段变了），不改配置也要 reload 才生效
	reloadForMap := func() error {
		if !mapChanged || strings.TrimSpace(st.master[paramPort25EhloMaps]) != wantPort25EhloMaps {
			return nil
		}
		_, rerr := runOK(ctx, h.run, "postfix", "reload")
		res.Reloaded = rerr == nil
		return rerr
	}

	// 先假设前置条件都满足算一遍：已经加固好的话就不必逐项检查了
	wanted := computePostfixHardening(postfixHardeningInput{Main: st.main, Master: st.master})
	if wanted.empty() {
		// 先调用再返回：reloadForMap 会改 res，不能和 res 写在同一个 return 里
		err = reloadForMap()
		return res, err
	}

	// 只检查这次要用到的前置条件
	in := postfixHardeningInput{Main: st.main, Master: st.master}
	needs := make(map[string]bool, len(wanted.Main))
	for _, s := range wanted.Main {
		needs[s.Name] = true
	}
	if needs[paramSenderLoginMaps] || needs[paramSenderRestrictions] {
		in.SenderLoginMapsIssue = h.lookupIssue(ctx, SenderLoginMapsFile)
	}
	if needs[paramVirtualAliasMaps] {
		in.AliasMapsExactIssue = h.lookupIssue(ctx, VirtualAliasMapsExactFile)
	}
	if len(wanted.Master) > 0 {
		in.Port25Issue = h.port25Issue(ctx, st)
	}

	plan := computePostfixHardening(in)
	res.Skipped = append(res.Skipped, plan.Skipped...)
	if plan.empty() {
		err = reloadForMap()
		return res, err
	}

	// 基线不正常（postfix 还没起来、内网本来就拿不到 AUTH）时不动配置，否则改完也分不清是谁的问题
	if err = h.probe(ctx); err != nil {
		return res, fmt.Errorf("postfix is not healthy, hardening postponed: %w", err)
	}

	if err = h.apply(ctx, plan); err != nil {
		return res, err
	}

	res.Changed = append(append(res.Changed, plan.Main...), plan.Master...)
	res.Reloaded = true
	return res, nil
}

func validatePostfixSetting(s postfixSetting, pattern *regexp.Regexp) error {
	if !pattern.MatchString(s.Name) {
		return fmt.Errorf("invalid postfix parameter name %q", s.Name)
	}
	// 值里带换行就能往配置文件追加任意参数
	if strings.ContainsAny(s.Value, "\r\n\x00") {
		return fmt.Errorf("invalid value for postfix parameter %s", s.Name)
	}
	return nil
}

func (p postfixHardeningPlan) validate() error {
	for _, s := range p.Main {
		if err := validatePostfixSetting(s, mainParamNamePattern); err != nil {
			return err
		}
	}
	for _, s := range p.Master {
		if err := validatePostfixSetting(s, masterParamNamePattern); err != nil {
			return err
		}
	}
	return nil
}

func settingArgs(settings []postfixSetting) []string {
	args := make([]string, 0, len(settings))
	for _, s := range settings {
		args = append(args, s.Name+"="+s.Value)
	}
	return args
}

// apply 把方案写进 main.cf / master.cf 并 reload。
// 写回之后任何一步失败（含改动后的自检）都恢复原文件并再次 reload，返回的错误包着 errRolledBack。
func (h *postfixHardener) apply(ctx context.Context, plan postfixHardeningPlan) (err error) {
	if err = plan.validate(); err != nil {
		return err
	}
	if plan.empty() {
		return nil
	}

	out, err := runOK(ctx, h.run, "mktemp", "-d", stagingDirTemplate)
	if err != nil {
		return err
	}
	// mktemp 的输出要当目录用、最后还要 rm -rf，格式不对就不能用
	dir := strings.TrimSpace(out)
	if !stagingDirPattern.MatchString(dir) {
		return fmt.Errorf("unexpected staging directory %q", dir)
	}
	defer func() {
		// 清理不受调用方取消的影响
		_, _ = runOK(context.WithoutCancel(ctx), h.run, "rm", "-rf", dir)
	}()

	stagedMain, stagedMaster := dir+"/main.cf", dir+"/master.cf"
	origMain, origMaster := dir+"/main.cf.orig", dir+"/master.cf.orig"

	// 副本：一份用来改，一份原样留着，用于写回前比对和失败时回滚
	for _, argv := range [][]string{
		{"cp", postfixLiveMainCf, postfixLiveMasterCf, dir + "/"},
		{"cp", stagedMain, origMain},
		{"cp", stagedMaster, origMaster},
	} {
		if _, err = runOK(ctx, h.run, argv...); err != nil {
			return err
		}
	}

	if len(plan.Main) > 0 {
		if _, err = runOK(ctx, h.run, append([]string{"postconf", "-c", dir, "-e"}, settingArgs(plan.Main)...)...); err != nil {
			return err
		}
	}
	if len(plan.Master) > 0 {
		if _, err = runOK(ctx, h.run, append([]string{"postconf", "-c", dir, "-e", "-P"}, settingArgs(plan.Master)...)...); err != nil {
			return err
		}
	}

	// 核对副本：postconf 读回来的值必须就是方案里的值
	staged, err := h.readState(ctx, dir)
	if err != nil {
		return err
	}
	for _, s := range plan.Main {
		if staged.main[s.Name] != s.Value {
			return fmt.Errorf("staged main.cf has %s = %q, expected %q", s.Name, staged.main[s.Name], s.Value)
		}
	}
	for _, s := range plan.Master {
		if staged.master[s.Name] != s.Value {
			return fmt.Errorf("staged master.cf has %s = %q, expected %q", s.Name, staged.master[s.Name], s.Value)
		}
	}

	// 复制之后线上文件被别处改过（后台改配置、中继同步）就放弃，下次再来，不能覆盖别人的改动
	for _, pair := range [][2]string{{origMain, postfixLiveMainCf}, {origMaster, postfixLiveMasterCf}} {
		if _, err = runOK(ctx, h.run, "cmp", "-s", pair[0], pair[1]); err != nil {
			return fmt.Errorf("%s changed while hardening was in progress: %w", pair[1], err)
		}
	}

	// 原地写回（cat >），保留挂载文件的 inode 和权限
	writeBack := func(ctx context.Context, src, dst string) error {
		_, werr := runOK(ctx, h.run, "sh", "-c", `cat "$1" > "$2"`, "sh", src, dst)
		return werr
	}
	rollback := func(cause error) error {
		// 回滚不受调用方取消的影响
		rctx := context.WithoutCancel(ctx)
		var failures []string
		if len(plan.Main) > 0 {
			if rerr := writeBack(rctx, origMain, postfixLiveMainCf); rerr != nil {
				failures = append(failures, rerr.Error())
			}
		}
		if len(plan.Master) > 0 {
			if rerr := writeBack(rctx, origMaster, postfixLiveMasterCf); rerr != nil {
				failures = append(failures, rerr.Error())
			}
		}
		if _, rerr := runOK(rctx, h.run, "postfix", "reload"); rerr != nil {
			failures = append(failures, rerr.Error())
		}
		if len(failures) > 0 {
			return fmt.Errorf("%w: %v; RESTORING THE ORIGINAL CONFIGURATION ALSO FAILED: %s", errRolledBack, cause, strings.Join(failures, "; "))
		}
		return fmt.Errorf("%w: %v", errRolledBack, cause)
	}

	if len(plan.Main) > 0 {
		if err = writeBack(ctx, stagedMain, postfixLiveMainCf); err != nil {
			return rollback(err)
		}
	}
	if len(plan.Master) > 0 {
		if err = writeBack(ctx, stagedMaster, postfixLiveMasterCf); err != nil {
			return rollback(err)
		}
	}
	if _, err = runOK(ctx, h.run, "postfix", "reload"); err != nil {
		return rollback(err)
	}
	if err = sleepContext(ctx, h.settle); err == nil {
		err = h.probe(ctx)
	}
	if err != nil {
		return rollback(fmt.Errorf("self-check after the change failed: %w", err))
	}

	return nil
}
