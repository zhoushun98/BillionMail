package mail_service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testStagingDir = "/tmp/billionmail-hardening.Ab12Cd"

	// postfix 镜像默认的 virtual_alias_maps，第一张表用 LIKE 查询
	imageAliasMaps = "pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf, pgsql:/etc/postfix/sql/pgsql_virtual_alias_domain_maps.cf, pgsql:/etc/postfix/sql/pgsql_virtual_alias_domain_catchall_maps.cf"
	exactAliasMaps = "pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf, pgsql:/etc/postfix/sql/pgsql_virtual_alias_domain_maps.cf, pgsql:/etc/postfix/sql/pgsql_virtual_alias_domain_catchall_maps.cf"

	testSenderLoginMaps = "pgsql:/etc/postfix/sql/pgsql_sender_login_maps.cf"
	testPort25Maps      = "cidr:/etc/postfix/conf/smtpd_port25_ehlo_keywords.cidr"
	testPort25Key       = "smtp/inet/smtpd_discard_ehlo_keyword_address_maps"

	// 线上 master.cf 里 25 端口的服务行
	smtpInetLine = "smtp       inet  n       -       n       -       -       smtpd"
)

// 线上三台加固前的 main.cf 取值（已核实）
func currentServerMain() map[string]string {
	return map[string]string{
		"smtpd_sender_login_maps":   "",
		"smtpd_sender_restrictions": "",
		"virtual_alias_maps":        imageAliasMaps,
		"disable_vrfy_command":      "no",
	}
}

// 线上 master.cf：25 端口没有 -o 覆盖，465/587 各有自己的覆盖
func currentServerMaster() map[string]string {
	return map[string]string{
		"submission/inet/smtpd_client_restrictions": "permit_mynetworks,permit_sasl_authenticated,reject",
		"submission/inet/smtpd_tls_security_level":  "encrypt",
		"smtps/inet/smtpd_tls_wrappermode":          "yes",
	}
}

func hardenedMain() map[string]string {
	return map[string]string{
		"smtpd_sender_login_maps":   testSenderLoginMaps,
		"smtpd_sender_restrictions": "reject_authenticated_sender_login_mismatch",
		"virtual_alias_maps":        exactAliasMaps,
		"disable_vrfy_command":      "yes",
	}
}

func hardenedMaster() map[string]string {
	m := currentServerMaster()
	m[testPort25Key] = testPort25Maps
	return m
}

func findSetting(settings []postfixSetting, name string) (postfixSetting, bool) {
	for _, s := range settings {
		if s.Name == name {
			return s, true
		}
	}
	return postfixSetting{}, false
}

func settingNames(settings []postfixSetting) []string {
	names := make([]string, 0, len(settings))
	for _, s := range settings {
		names = append(names, s.Name)
	}
	return names
}

func TestHardeningConstantsMatchTheServerLayout(t *testing.T) {
	assert.Equal(t, testSenderLoginMaps, wantSenderLoginMaps)
	assert.Equal(t, testPort25Maps, wantPort25EhloMaps)
	assert.Equal(t, testPort25Key, paramPort25EhloMaps)
}

func TestComputePostfixHardening_CurrentServer(t *testing.T) {
	plan := computePostfixHardening(postfixHardeningInput{Main: currentServerMain(), Master: currentServerMaster()})

	assert.Equal(t, []postfixSetting{
		{Name: "smtpd_sender_login_maps", Value: testSenderLoginMaps, Old: ""},
		{Name: "smtpd_sender_restrictions", Value: "reject_authenticated_sender_login_mismatch", Old: ""},
		{Name: "virtual_alias_maps", Value: exactAliasMaps, Old: imageAliasMaps},
		{Name: "disable_vrfy_command", Value: "yes", Old: "no"},
	}, plan.Main)
	// 只改 25 端口，465/587 不动
	assert.Equal(t, []postfixSetting{
		{Name: testPort25Key, Value: testPort25Maps, Old: ""},
	}, plan.Master)
	assert.Empty(t, plan.Skipped)
	assert.False(t, plan.empty())
	assert.NoError(t, plan.validate())
}

func TestComputePostfixHardening_AlreadyHardenedHasNoChanges(t *testing.T) {
	plan := computePostfixHardening(postfixHardeningInput{Main: hardenedMain(), Master: hardenedMaster()})
	assert.True(t, plan.empty())
	assert.Empty(t, plan.Skipped)

	// 已加固时前置条件有没有问题都无所谓，不产生改动，也不报跳过
	plan = computePostfixHardening(postfixHardeningInput{
		Main: hardenedMain(), Master: hardenedMaster(),
		SenderLoginMapsIssue: "x", AliasMapsExactIssue: "x", Port25Issue: "x",
	})
	assert.True(t, plan.empty())
	assert.Empty(t, plan.Skipped)

	// Postfix 的布尔值不区分大小写，YES 也算已关闭 VRFY
	main := hardenedMain()
	main["disable_vrfy_command"] = "YES"
	assert.True(t, computePostfixHardening(postfixHardeningInput{Main: main, Master: hardenedMaster()}).empty())
}

func TestComputePostfixHardening_SenderRestrictions(t *testing.T) {
	tests := []struct {
		name    string
		current string
		want    string
	}{
		{"empty", "", "reject_authenticated_sender_login_mismatch"},
		{
			// 原有内容原样保留：限制项和它的参数之间只用空格分隔也没关系
			"keeps other restrictions untouched",
			"check_sender_access hash:/etc/postfix/sender_access, reject_non_fqdn_sender",
			"reject_authenticated_sender_login_mismatch, check_sender_access hash:/etc/postfix/sender_access, reject_non_fqdn_sender",
		},
		{
			// 排在它前面的 permit_* 命中后，后面的检查就不执行了，所以必须挪到最前
			"moves an existing entry to the front",
			"permit_mynetworks, reject_authenticated_sender_login_mismatch, reject_unknown_sender_domain",
			"reject_authenticated_sender_login_mismatch, permit_mynetworks, reject_unknown_sender_domain",
		},
		{
			"keeps a brace group as one item",
			"check_sender_access inline:{ spam@example.com=REJECT, ok@example.com=OK }",
			"reject_authenticated_sender_login_mismatch, check_sender_access inline:{ spam@example.com=REJECT, ok@example.com=OK }",
		},
		{
			"already first is left untouched",
			"reject_authenticated_sender_login_mismatch permit_mynetworks",
			"reject_authenticated_sender_login_mismatch permit_mynetworks",
		},
		{
			// Postfix 的限制项名称不区分大小写
			"already first in another case",
			"Reject_Authenticated_Sender_Login_Mismatch, permit",
			"Reject_Authenticated_Sender_Login_Mismatch, permit",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main := hardenedMain()
			main["smtpd_sender_restrictions"] = tt.current
			plan := computePostfixHardening(postfixHardeningInput{Main: main, Master: hardenedMaster()})

			got, changed := findSetting(plan.Main, "smtpd_sender_restrictions")
			if tt.want == tt.current {
				assert.False(t, changed, "已满足要求时不应改写：%+v", got)
				return
			}
			require.True(t, changed)
			assert.Equal(t, tt.want, got.Value)
			assert.Equal(t, tt.current, got.Old)
			// 另一项已经到位，不该跟着改
			assert.Equal(t, []string{"smtpd_sender_restrictions"}, settingNames(plan.Main))
		})
	}
}

func TestComputePostfixHardening_SenderLoginMaps(t *testing.T) {
	tests := []struct {
		name    string
		current string
		want    string
	}{
		{"empty", "", testSenderLoginMaps},
		{
			// 管理员自己加的查表保留在后面
			"keeps other maps",
			"hash:/etc/postfix/sender_login",
			testSenderLoginMaps + ", hash:/etc/postfix/sender_login",
		},
		{
			"already listed, anywhere",
			"hash:/etc/postfix/sender_login, " + testSenderLoginMaps,
			"hash:/etc/postfix/sender_login, " + testSenderLoginMaps,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main := hardenedMain()
			main["smtpd_sender_login_maps"] = tt.current
			plan := computePostfixHardening(postfixHardeningInput{Main: main, Master: hardenedMaster()})

			got, changed := findSetting(plan.Main, "smtpd_sender_login_maps")
			if tt.want == tt.current {
				assert.False(t, changed)
				return
			}
			require.True(t, changed)
			assert.Equal(t, tt.want, got.Value)
		})
	}
}

func TestComputePostfixHardening_ReplacesOnlyTheLikeAliasMap(t *testing.T) {
	tests := []struct {
		name    string
		current string
		want    string
	}{
		{"postfix image default", imageAliasMaps, exactAliasMaps},
		{
			"keeps other entries and their order",
			"hash:/etc/postfix/virtual pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf,pgsql:/etc/postfix/sql/custom.cf",
			"hash:/etc/postfix/virtual, pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf, pgsql:/etc/postfix/sql/custom.cf",
		},
		{
			"keeps the proxy: prefix",
			"proxy:pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf",
			"proxy:pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf",
		},
		{
			"drops the like map when the exact map is already listed",
			"pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf, pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf",
			"pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf",
		},
		{"like map not listed", "hash:/etc/postfix/virtual", "hash:/etc/postfix/virtual"},
		{"a similarly named file is not the like map", "pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf.bak", "pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps.cf.bak"},
		{"already exact", exactAliasMaps, exactAliasMaps},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main := hardenedMain()
			main["virtual_alias_maps"] = tt.current
			plan := computePostfixHardening(postfixHardeningInput{Main: main, Master: hardenedMaster()})

			got, changed := findSetting(plan.Main, "virtual_alias_maps")
			if tt.want == tt.current {
				assert.False(t, changed, "不应改写：%+v", got)
				return
			}
			require.True(t, changed)
			assert.Equal(t, tt.want, got.Value)
		})
	}
}

func TestComputePostfixHardening_RewritesAnotherPort25Map(t *testing.T) {
	master := hardenedMaster()
	master[testPort25Key] = "cidr:/etc/postfix/conf/something_else.cidr"
	plan := computePostfixHardening(postfixHardeningInput{Main: hardenedMain(), Master: master})

	assert.Empty(t, plan.Main)
	assert.Equal(t, []postfixSetting{
		{Name: testPort25Key, Value: testPort25Maps, Old: "cidr:/etc/postfix/conf/something_else.cidr"},
	}, plan.Master)
}

// 前置条件不满足的项跳过并说明原因，其余照常
func TestComputePostfixHardening_SkipsItemsThatAreNotReady(t *testing.T) {
	in := postfixHardeningInput{Main: currentServerMain(), Master: currentServerMaster(), SenderLoginMapsIssue: "login map is broken"}
	plan := computePostfixHardening(in)
	assert.Equal(t, []string{"virtual_alias_maps", "disable_vrfy_command"}, settingNames(plan.Main))
	assert.Len(t, plan.Master, 1)
	require.Len(t, plan.Skipped, 1)
	assert.Contains(t, plan.Skipped[0], "smtpd_sender_login_maps")
	assert.Contains(t, plan.Skipped[0], "smtpd_sender_restrictions")
	assert.Contains(t, plan.Skipped[0], "login map is broken")

	in = postfixHardeningInput{Main: currentServerMain(), Master: currentServerMaster(), AliasMapsExactIssue: "alias map is broken"}
	plan = computePostfixHardening(in)
	assert.Equal(t, []string{"smtpd_sender_login_maps", "smtpd_sender_restrictions", "disable_vrfy_command"}, settingNames(plan.Main))
	require.Len(t, plan.Skipped, 1)
	assert.Contains(t, plan.Skipped[0], "virtual_alias_maps")
	assert.Contains(t, plan.Skipped[0], "alias map is broken")

	// 内网信息不可用时宁可不改 25 端口，也不能把 Webmail / core 自己锁在外面
	in = postfixHardeningInput{Main: currentServerMain(), Master: currentServerMaster(), Port25Issue: "internal network is unknown"}
	plan = computePostfixHardening(in)
	assert.Empty(t, plan.Master)
	assert.Len(t, plan.Main, 4)
	require.Len(t, plan.Skipped, 1)
	assert.Contains(t, plan.Skipped[0], testPort25Key)
	assert.Contains(t, plan.Skipped[0], "internal network is unknown")
}

func TestSplitPostfixList(t *testing.T) {
	assert.Empty(t, splitPostfixList(""))
	assert.Empty(t, splitPostfixList(" , \t"))
	assert.Equal(t, []string{"a", "b", "c"}, splitPostfixList(" a, b\tc ,"))
	assert.Equal(t,
		[]string{"check_sender_access", "inline:{ a@example.com=REJECT, b@example.com=OK }", "permit"},
		splitPostfixList("check_sender_access inline:{ a@example.com=REJECT, b@example.com=OK }, permit"))
	assert.Equal(t, []string{"silent-discard", "auth"}, splitPostfixList("silent-discard,auth"))
}

func TestParsePostconfOutput(t *testing.T) {
	// 容器里执行命令时 stdout 和 stderr 拼在一起返回，postconf 的告警会跟在值后面
	out := "smtpd_sender_restrictions = \n" +
		"virtual_alias_maps = pgsql:/a.cf, pgsql:/b.cf\n" +
		"smtpd_client_restrictions = check_client_access inline:{ 192.0.2.1=REJECT }\n" +
		"submission/inet/smtpd_client_restrictions = permit_mynetworks,permit_sasl_authenticated,reject\n" +
		"127.0.0.1:10025/inet/smtpd_tls_security_level = none\n" +
		"smtp/inet/smtpd_discard_ehlo_keyword_address_maps = cidr:/etc/postfix/conf/x.cidr\r\n" +
		"\n" +
		"postconf: warning: /etc/postfix/master.cf: undefined parameter: mua_sender_restrictions\n" +
		"postconf: warning: open \"pgsql\" configuration \"/etc/postfix/sql/x.cf\": No such file or directory\n" +
		"postconf: warning: unmatched request: \"smtp/inet/x\"\n"

	assert.Equal(t, map[string]string{
		"smtpd_sender_restrictions":                         "",
		"virtual_alias_maps":                                "pgsql:/a.cf, pgsql:/b.cf",
		"smtpd_client_restrictions":                         "check_client_access inline:{ 192.0.2.1=REJECT }",
		"submission/inet/smtpd_client_restrictions":         "permit_mynetworks,permit_sasl_authenticated,reject",
		"127.0.0.1:10025/inet/smtpd_tls_security_level":     "none",
		"smtp/inet/smtpd_discard_ehlo_keyword_address_maps": "cidr:/etc/postfix/conf/x.cidr",
	}, parsePostconfOutput(out))
}

func TestPort25ServiceIsSmtpd(t *testing.T) {
	assert.True(t, port25ServiceIsSmtpd(smtpInetLine+"\n"))
	assert.True(t, port25ServiceIsSmtpd(smtpInetLine+" -o smtpd_discard_ehlo_keyword_address_maps=cidr:/x\n"))
	assert.False(t, port25ServiceIsSmtpd("smtp       inet  n       -       n       -       1       postscreen\n"))
	assert.False(t, port25ServiceIsSmtpd("postconf: warning: unmatched request: \"smtp/inet\"\n"))
	assert.False(t, port25ServiceIsSmtpd("smtp       unix  -       -       n       -       -       smtp\n"))
	assert.False(t, port25ServiceIsSmtpd(""))
}

func TestPort25EhloMapContent(t *testing.T) {
	content := port25EhloMapContent(testNetwork())

	var rules []string
	for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, strings.Join(strings.Fields(line), " "))
	}
	// 顺序就是匹配顺序：网关必须排在内网网段前面
	assert.Equal(t, []string{
		"172.66.1.1 silent-discard,auth",
		"172.66.1.0/24 silent-discard",
		"127.0.0.0/8 silent-discard",
		"::1 silent-discard",
		"0.0.0.0/0 silent-discard,auth",
		"::/0 silent-discard,auth",
	}, rules)

	// 这个文件由 Postfix 解析，只放 ASCII
	for _, r := range content {
		require.Less(t, r, rune(128))
	}
	assert.True(t, strings.HasSuffix(content, "\n"))
}

func TestEhloResultDiscardsAuth(t *testing.T) {
	assert.True(t, ehloResultDiscardsAuth("silent-discard,auth"))
	assert.True(t, ehloResultDiscardsAuth("silent-discard, AUTH"))
	assert.False(t, ehloResultDiscardsAuth("silent-discard"))
	assert.False(t, ehloResultDiscardsAuth(""))
	assert.False(t, ehloResultDiscardsAuth("authx"))
}

func TestWriteFileIfChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "file.conf")

	changed, err := writeFileIfChanged(path, "a\n", 0644)
	require.NoError(t, err)
	assert.True(t, changed)

	changed, err = writeFileIfChanged(path, "a\n", 0644)
	require.NoError(t, err)
	assert.False(t, changed, "内容相同不重写")

	changed, err = writeFileIfChanged(path, "b\n", 0644)
	require.NoError(t, err)
	assert.True(t, changed)

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "b\n", string(data))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0644), info.Mode().Perm())
	_, err = os.Stat(path + ".tmp")
	assert.True(t, os.IsNotExist(err), "临时文件不能留下")
}

// fakePostfixContainer 模拟 postfix 容器：live* 是挂载进来的 main.cf / master.cf，staged* 是临时目录里的副本
type fakePostfixContainer struct {
	t *testing.T

	liveMain, liveMaster     map[string]string
	stagedMain, stagedMaster map[string]string
	origMain, origMaster     map[string]string

	port25Line   string            // postconf -M smtp/inet 的输出
	mktempOutput string            // mktemp 的输出，默认是正常的临时目录
	ignoreEdits  bool              // postconf -e 返回成功但不生效，用来测试写回前的核对
	failPrefix   string            // 命令行以它开头时模拟退出码非 0
	lookups      map[string]string // postmap -q 的结果："表 键" → 结果；没有的键按“没找到”处理
	lookupError  map[string]string // 表 → 查表失败时的输出
	editLive     func()            // 在 postconf -e 之后改动线上配置，模拟别处并发修改

	calls   [][]string
	reloads int
}

func newFakePostfixContainer(t *testing.T, main, master map[string]string) *fakePostfixContainer {
	n := testNetwork()
	return &fakePostfixContainer{
		t:            t,
		liveMain:     cloneStringMap(main),
		liveMaster:   cloneStringMap(master),
		port25Line:   smtpInetLine + "\n",
		mktempOutput: testStagingDir + "\n",
		lookups: map[string]string{
			testPort25Maps + " " + n.Self.String():    "silent-discard",
			testPort25Maps + " " + n.Gateway.String(): "silent-discard,auth",
			testPort25Maps + " 127.0.0.1":             "silent-discard",
			testPort25Maps + " 192.0.2.1":             "silent-discard,auth",
			testPort25Maps + " 2001:db8::1":           "silent-discard,auth",
		},
		lookupError: map[string]string{},
	}
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

func (f *fakePostfixContainer) run(_ context.Context, argv ...string) (string, int, error) {
	f.calls = append(f.calls, append([]string(nil), argv...))
	if f.failPrefix != "" && strings.HasPrefix(strings.Join(argv, " "), f.failPrefix) {
		return "simulated failure", 1, nil
	}

	switch argv[0] {
	case "postconf":
		return f.postconf(argv[1:]), 0, nil
	case "postmap":
		require.Len(f.t, argv, 4)
		require.Equal(f.t, "-q", argv[1])
		if out, bad := f.lookupError[argv[3]]; bad {
			return out, 1, nil
		}
		if result, ok := f.lookups[argv[3]+" "+argv[2]]; ok {
			return result + "\n", 0, nil
		}
		return "", 1, nil
	case "mktemp":
		require.Equal(f.t, []string{"mktemp", "-d", "/tmp/billionmail-hardening.XXXXXX"}, argv)
		return f.mktempOutput, 0, nil
	case "cp":
		switch {
		case len(argv) == 4:
			require.Equal(f.t, []string{"cp", "/etc/postfix/main.cf", "/etc/postfix/master.cf", testStagingDir + "/"}, argv)
			f.stagedMain, f.stagedMaster = cloneStringMap(f.liveMain), cloneStringMap(f.liveMaster)
		case argv[1] == testStagingDir+"/main.cf":
			require.Equal(f.t, testStagingDir+"/main.cf.orig", argv[2])
			f.origMain = cloneStringMap(f.stagedMain)
		case argv[1] == testStagingDir+"/master.cf":
			require.Equal(f.t, testStagingDir+"/master.cf.orig", argv[2])
			f.origMaster = cloneStringMap(f.stagedMaster)
		default:
			f.t.Fatalf("unexpected cp %q", argv)
		}
		return "", 0, nil
	case "cmp":
		require.Len(f.t, argv, 4)
		require.Equal(f.t, "-s", argv[1])
		same := false
		switch argv[3] {
		case "/etc/postfix/main.cf":
			require.Equal(f.t, testStagingDir+"/main.cf.orig", argv[2])
			same = fmt.Sprint(f.origMain) == fmt.Sprint(f.liveMain)
		case "/etc/postfix/master.cf":
			require.Equal(f.t, testStagingDir+"/master.cf.orig", argv[2])
			same = fmt.Sprint(f.origMaster) == fmt.Sprint(f.liveMaster)
		default:
			f.t.Fatalf("unexpected cmp %q", argv)
		}
		if same {
			return "", 0, nil
		}
		return "", 1, nil
	case "sh":
		// 必须原地写回（cat >），不能 rename：单文件挂载上 rename 会 EBUSY
		require.Len(f.t, argv, 6)
		require.Equal(f.t, []string{"sh", "-c", `cat "$1" > "$2"`, "sh"}, argv[:4])
		src := map[string]map[string]string{
			testStagingDir + "/main.cf":        f.stagedMain,
			testStagingDir + "/master.cf":      f.stagedMaster,
			testStagingDir + "/main.cf.orig":   f.origMain,
			testStagingDir + "/master.cf.orig": f.origMaster,
		}[argv[4]]
		require.NotNil(f.t, src, "unexpected source %q", argv[4])
		switch argv[5] {
		case "/etc/postfix/main.cf":
			require.Contains(f.t, argv[4], "/main.cf")
			f.liveMain = cloneStringMap(src)
		case "/etc/postfix/master.cf":
			require.Contains(f.t, argv[4], "/master.cf")
			f.liveMaster = cloneStringMap(src)
		default:
			f.t.Fatalf("unexpected write-back target %q", argv[5])
		}
		return "", 0, nil
	case "postfix":
		require.Equal(f.t, []string{"postfix", "reload"}, argv)
		f.reloads++
		return "postfix/postfix-script: refreshing the Postfix mail system\n", 0, nil
	case "rm":
		require.Equal(f.t, []string{"rm", "-rf", testStagingDir}, argv)
		f.stagedMain, f.stagedMaster, f.origMain, f.origMaster = nil, nil, nil, nil
		return "", 0, nil
	}

	f.t.Fatalf("unexpected command %q", argv)
	return "", 1, nil
}

func (f *fakePostfixContainer) postconf(args []string) string {
	main, master := f.liveMain, f.liveMaster
	staged := len(args) >= 2 && args[0] == "-c"
	if staged {
		require.Equal(f.t, testStagingDir, args[1])
		require.NotNil(f.t, f.stagedMain, "postconf -c 之前必须先复制出副本")
		main, master = f.stagedMain, f.stagedMaster
		args = args[2:]
	}

	if len(args) > 0 && args[0] == "-e" {
		require.True(f.t, staged, "不能直接 postconf -e 挂载进来的 main.cf / master.cf")
		target := main
		args = args[1:]
		if len(args) > 0 && args[0] == "-P" {
			target = master
			args = args[1:]
		}
		for _, arg := range args {
			name, value, ok := strings.Cut(arg, "=")
			require.True(f.t, ok, "postconf -e 的参数必须是 name=value：%q", arg)
			if !f.ignoreEdits {
				target[name] = value
			}
		}
		if f.editLive != nil {
			f.editLive()
		}
		return ""
	}

	var b strings.Builder
	switch {
	case len(args) == 2 && args[0] == "-M":
		require.Equal(f.t, "smtp/inet", args[1])
		b.WriteString(f.port25Line)
	case len(args) == 1 && args[0] == "-P":
		keys := make([]string, 0, len(master))
		for k := range master {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s = %s\n", k, master[k])
		}
	default:
		for _, name := range args {
			fmt.Fprintf(&b, "%s = %s\n", name, main[name])
		}
	}
	// 真实环境里 stderr 的告警会拼在 stdout 后面
	b.WriteString("\npostconf: warning: /etc/postfix/master.cf: undefined parameter: mua_sender_restrictions\n")
	return b.String()
}

func (f *fakePostfixContainer) ran(name string) bool {
	for _, c := range f.calls {
		if c[0] == name {
			return true
		}
	}
	return false
}

func (f *fakePostfixContainer) count(prefix ...string) int {
	n := 0
	for _, c := range f.calls {
		if len(c) >= len(prefix) && strings.Join(c[:len(prefix)], " ") == strings.Join(prefix, " ") {
			n++
		}
	}
	return n
}

// postfixTestEnv 准备好 core 视角的目录（查表配置已由 relay 同步好）和一个 hardener
type postfixTestEnv struct {
	f       *fakePostfixContainer
	h       *postfixHardener
	probes  int
	probeFn func(call int) error
}

func newPostfixTestEnv(t *testing.T, main, master map[string]string) *postfixTestEnv {
	env := &postfixTestEnv{f: newFakePostfixContainer(t, main, master)}

	sqlDir := filepath.Join(t.TempDir(), "sql")
	require.NoError(t, os.MkdirAll(sqlDir, 0755))
	for _, name := range []string{SenderLoginMapsFile, VirtualAliasMapsExactFile} {
		require.NoError(t, os.WriteFile(filepath.Join(sqlDir, name), []byte("query = SELECT 1"), 0644))
	}

	n := testNetwork()
	env.h = &postfixHardener{
		run:     env.f.run,
		sqlDir:  sqlDir,
		confDir: filepath.Join(t.TempDir(), "conf"),
		network: &n,
		probe: func(context.Context) error {
			env.probes++
			if env.probeFn != nil {
				return env.probeFn(env.probes)
			}
			return nil
		},
	}
	return env
}

func TestHardenPostfix_AppliesOnCurrentServerThenIsIdempotent(t *testing.T) {
	ctx := context.Background()
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	f := env.f

	res, err := env.h.harden(ctx)
	require.NoError(t, err)

	assert.Equal(t, hardenedMain(), f.liveMain)
	assert.Equal(t, hardenedMaster(), f.liveMaster)
	assert.Equal(t, 1, f.reloads)
	assert.True(t, res.Reloaded)
	assert.Equal(t, 2, env.probes, "改动前确认基线一次，改动后自检一次")
	assert.Empty(t, res.Skipped)
	assert.Equal(t,
		[]string{"smtpd_sender_login_maps", "smtpd_sender_restrictions", "virtual_alias_maps", "disable_vrfy_command", testPort25Key},
		settingNames(res.Changed))

	// 屏蔽表已经写到 core 视角的 conf 目录
	data, err := os.ReadFile(filepath.Join(env.h.confDir, port25EhloMapFile))
	require.NoError(t, err)
	assert.Equal(t, port25EhloMapContent(testNetwork()), string(data))

	mainNames := []string{"smtpd_sender_login_maps", "smtpd_sender_restrictions", "virtual_alias_maps", "disable_vrfy_command"}
	probeKey := "billionmail-hardening-probe@invalid.invalid"
	assert.Equal(t, [][]string{
		// 读当前配置
		append([]string{"postconf"}, mainNames...),
		{"postconf", "-P"},
		{"postconf", "-M", "smtp/inet"},
		// 前置检查：两个查表能查，屏蔽表的结果符合预期
		{"postmap", "-q", probeKey, testSenderLoginMaps},
		{"postmap", "-q", probeKey, "pgsql:/etc/postfix/sql/pgsql_virtual_alias_maps_exact.cf"},
		{"postmap", "-q", "172.66.1.6", testPort25Maps},
		{"postmap", "-q", "172.66.1.1", testPort25Maps},
		{"postmap", "-q", "127.0.0.1", testPort25Maps},
		{"postmap", "-q", "192.0.2.1", testPort25Maps},
		{"postmap", "-q", "2001:db8::1", testPort25Maps},
		// 复制副本、改副本、核对副本
		{"mktemp", "-d", "/tmp/billionmail-hardening.XXXXXX"},
		{"cp", "/etc/postfix/main.cf", "/etc/postfix/master.cf", testStagingDir + "/"},
		{"cp", testStagingDir + "/main.cf", testStagingDir + "/main.cf.orig"},
		{"cp", testStagingDir + "/master.cf", testStagingDir + "/master.cf.orig"},
		{"postconf", "-c", testStagingDir, "-e",
			"smtpd_sender_login_maps=" + testSenderLoginMaps,
			"smtpd_sender_restrictions=reject_authenticated_sender_login_mismatch",
			"virtual_alias_maps=" + exactAliasMaps,
			"disable_vrfy_command=yes"},
		{"postconf", "-c", testStagingDir, "-e", "-P", testPort25Key + "=" + testPort25Maps},
		append([]string{"postconf", "-c", testStagingDir}, mainNames...),
		{"postconf", "-c", testStagingDir, "-P"},
		{"postconf", "-c", testStagingDir, "-M", "smtp/inet"},
		// 线上文件没被别处改过才写回
		{"cmp", "-s", testStagingDir + "/main.cf.orig", "/etc/postfix/main.cf"},
		{"cmp", "-s", testStagingDir + "/master.cf.orig", "/etc/postfix/master.cf"},
		{"sh", "-c", `cat "$1" > "$2"`, "sh", testStagingDir + "/main.cf", "/etc/postfix/main.cf"},
		{"sh", "-c", `cat "$1" > "$2"`, "sh", testStagingDir + "/master.cf", "/etc/postfix/master.cf"},
		{"postfix", "reload"},
		{"rm", "-rf", testStagingDir},
	}, f.calls)

	// 已加固：只读配置，不查表、不写、不 reload、不自检
	f.calls = nil
	res, err = env.h.harden(ctx)
	require.NoError(t, err)
	assert.Empty(t, res.Changed)
	assert.Empty(t, res.Skipped)
	assert.False(t, res.Reloaded)
	assert.Equal(t, 1, f.reloads)
	assert.Equal(t, 2, env.probes)
	assert.Equal(t, [][]string{
		append([]string{"postconf"}, mainNames...),
		{"postconf", "-P"},
		{"postconf", "-M", "smtp/inet"},
	}, f.calls)
}

// 只有部分项需要改时，只检查、只写需要的部分
func TestHardenPostfix_OnlyMainChanges(t *testing.T) {
	main := hardenedMain()
	main["disable_vrfy_command"] = "no"
	env := newPostfixTestEnv(t, main, hardenedMaster())

	res, err := env.h.harden(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"disable_vrfy_command"}, settingNames(res.Changed))
	assert.Equal(t, hardenedMain(), env.f.liveMain)
	assert.False(t, env.f.ran("postmap"), "不涉及查表和屏蔽表的改动不需要做查表检查")
	for _, c := range env.f.calls {
		if c[0] == "sh" {
			assert.Equal(t, "/etc/postfix/main.cf", c[5], "只应写回 main.cf")
		}
		assert.NotContains(t, c, "-e -P")
	}
	assert.Zero(t, env.f.count("postconf", "-c", testStagingDir, "-e", "-P"), "master.cf 不应被修改")
}

func TestHardenPostfix_SkipsWhatIsNotReady(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	// 查表配置还没生成；内网信息也不可用
	require.NoError(t, os.RemoveAll(env.h.sqlDir))
	env.h.network = nil
	env.h.networkIssue = "IPV4_NETWORK is invalid"

	res, err := env.h.harden(context.Background())
	require.NoError(t, err)

	// 只关闭 VRFY；发信人绑定、别名表、25 端口都保持原样
	want := currentServerMain()
	want["disable_vrfy_command"] = "yes"
	assert.Equal(t, want, env.f.liveMain)
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
	assert.Equal(t, []string{"disable_vrfy_command"}, settingNames(res.Changed))
	require.Len(t, res.Skipped, 3)
	assert.Contains(t, strings.Join(res.Skipped, "\n"), "IPV4_NETWORK is invalid")
	assert.Contains(t, strings.Join(res.Skipped, "\n"), SenderLoginMapsFile)
	assert.Contains(t, strings.Join(res.Skipped, "\n"), VirtualAliasMapsExactFile)

	_, statErr := os.Stat(filepath.Join(env.h.confDir, port25EhloMapFile))
	assert.True(t, os.IsNotExist(statErr), "不知道内网网段就不该生成屏蔽表")
}

// 查表配置文件在，但在 postfix 里查不了（数据库账号不对等）：引用它会让收发信全部 451，必须跳过
func TestHardenPostfix_SkipsMapsThatDoNotWork(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.lookupError[testSenderLoginMaps] = "postmap: warning: connect to pgsql server pgsql: FATAL:  password authentication failed for user \"billionmail\"\n" +
		"postmap: fatal: table pgsql:/etc/postfix/sql/pgsql_sender_login_maps.cf: query error: Success\n"

	res, err := env.h.harden(context.Background())
	require.NoError(t, err)

	assert.Equal(t, "", env.f.liveMain["smtpd_sender_login_maps"])
	assert.Equal(t, "", env.f.liveMain["smtpd_sender_restrictions"])
	assert.Equal(t, exactAliasMaps, env.f.liveMain["virtual_alias_maps"], "另一张表是好的，照常切换")
	assert.Equal(t, hardenedMaster(), env.f.liveMaster)
	require.Len(t, res.Skipped, 1)
	assert.Contains(t, res.Skipped[0], "password authentication failed")
}

// 屏蔽表的查询结果不对（比如 core 自己会被屏蔽 AUTH）时不能启用
func TestHardenPostfix_SkipsPort25WhenTheMapIsWrong(t *testing.T) {
	cases := map[string]func(f *fakePostfixContainer){
		"core 自己会被屏蔽": func(f *fakePostfixContainer) { f.lookups[testPort25Maps+" 172.66.1.6"] = "silent-discard,auth" },
		"网关没有被屏蔽":     func(f *fakePostfixContainer) { f.lookups[testPort25Maps+" 172.66.1.1"] = "silent-discard" },
		"外部地址没有被屏蔽":   func(f *fakePostfixContainer) { delete(f.lookups, testPort25Maps+" 192.0.2.1") },
		"查表失败": func(f *fakePostfixContainer) {
			f.lookupError[testPort25Maps] = "postmap: fatal: open /etc/postfix/conf/smtpd_port25_ehlo_keywords.cidr: No such file or directory\n"
		},
		"25 端口不是 smtpd": func(f *fakePostfixContainer) {
			f.port25Line = "smtp       inet  n       -       n       -       1       postscreen\n"
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
			breakIt(env.f)

			res, err := env.h.harden(context.Background())
			require.NoError(t, err)
			assert.Equal(t, currentServerMaster(), env.f.liveMaster, "25 端口不应被改动")
			assert.Equal(t, hardenedMain(), env.f.liveMain, "main.cf 的项照常")
			require.Len(t, res.Skipped, 1)
			assert.Contains(t, res.Skipped[0], testPort25Key)
		})
	}
}

// postfix 还没起来、或内网本来就拿不到 AUTH 时不动配置
func TestHardenPostfix_PostponedWhenBaselineIsUnhealthy(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.probeFn = func(int) error { return errors.New("dial tcp: connection refused") }

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRolledBack, "还没动配置，不算回滚，下次还要再试")
	assert.Equal(t, currentServerMain(), env.f.liveMain)
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
	assert.False(t, env.f.ran("mktemp"))
	assert.Zero(t, env.f.reloads)
}

// 改完之后内网拿不到 AUTH 了（Webmail 和 core 自己会发不了信）：恢复原配置
func TestHardenPostfix_RollsBackWhenSelfCheckFails(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.probeFn = func(call int) error {
		if call == 1 {
			return nil
		}
		return errors.New("postfix:25 does not offer AUTH to the internal network")
	}

	res, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "does not offer AUTH")
	assert.Empty(t, res.Changed)
	assert.Equal(t, currentServerMain(), env.f.liveMain)
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
	assert.Equal(t, 2, env.f.reloads, "写入后 reload 一次，恢复后再 reload 一次")
	assert.Equal(t, []string{"rm", "-rf", testStagingDir}, env.f.calls[len(env.f.calls)-1], "临时目录照样要清理")
}

func TestHardenPostfix_RollsBackWhenReloadFails(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.failPrefix = "postfix reload"

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "RESTORING THE ORIGINAL CONFIGURATION ALSO FAILED", "恢复后的 reload 也失败时要明确报出来")
	assert.Equal(t, currentServerMain(), env.f.liveMain, "文件本身已恢复")
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
}

func TestHardenPostfix_ReadFailureChangesNothing(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.failPrefix = "postconf -P"

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRolledBack)
	assert.False(t, env.f.ran("mktemp"))
	assert.Zero(t, env.f.reloads)
}

func TestHardenPostfix_EditFailureLeavesLiveConfigUntouched(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.failPrefix = "postconf -c " + testStagingDir + " -e -P"

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRolledBack)
	assert.Equal(t, currentServerMain(), env.f.liveMain)
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
	assert.False(t, env.f.ran("sh"), "出错后不能写回挂载的配置")
	assert.Zero(t, env.f.reloads)
	assert.Equal(t, []string{"rm", "-rf", testStagingDir}, env.f.calls[len(env.f.calls)-1], "临时目录照样要清理")
}

// postconf 写完后副本里的值与方案不符时，不能写回线上配置
func TestHardenPostfix_VerifiesStagedCopyBeforeWritingBack(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.ignoreEdits = true

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.Equal(t, currentServerMain(), env.f.liveMain)
	assert.Equal(t, currentServerMaster(), env.f.liveMaster)
	assert.False(t, env.f.ran("sh"))
	assert.Zero(t, env.f.reloads)
	assert.Equal(t, []string{"rm", "-rf", testStagingDir}, env.f.calls[len(env.f.calls)-1])
}

// 复制副本之后线上文件被别处改了（后台改配置、中继同步）：放弃这一次，不能覆盖别人的改动
func TestHardenPostfix_AbortsWhenLiveConfigChangesUnderneath(t *testing.T) {
	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	env.f.editLive = func() { env.f.liveMain["message_size_limit"] = "20480000" }

	_, err := env.h.harden(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "changed while hardening was in progress")
	assert.Equal(t, "20480000", env.f.liveMain["message_size_limit"])
	assert.Equal(t, "no", env.f.liveMain["disable_vrfy_command"])
	assert.False(t, env.f.ran("sh"))
	assert.Zero(t, env.f.reloads)
}

// mktemp 输出异常时不能拿它当目录用，更不能 rm -rf 它
func TestHardenPostfix_RejectsUnexpectedStagingDir(t *testing.T) {
	for _, out := range []string{"", "/etc/postfix\n", "/tmp/billionmail-hardening.Ab12Cd/../..\n", "mktemp: failed\n", "/tmp/billionmail-hardening.Ab12Cd\n/etc\n"} {
		env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
		env.f.mktempOutput = out

		_, err := env.h.harden(context.Background())
		require.Error(t, err, "mktemp output %q", out)
		assert.False(t, env.f.ran("cp"), "mktemp output %q", out)
		assert.False(t, env.f.ran("rm"), "mktemp output %q", out)
	}
}

// 值里带换行就能往 main.cf 追加任意参数，写入前必须拒绝
func TestPostfixPlanValidate(t *testing.T) {
	bad := []postfixHardeningPlan{
		{Main: []postfixSetting{{Name: "smtpd_sender_restrictions", Value: "permit\nmynetworks = 0.0.0.0/0"}}},
		{Master: []postfixSetting{{Name: testPort25Key, Value: "cidr:/x\r\n"}}},
		{Main: []postfixSetting{{Name: "bad name", Value: "yes"}}},
		{Main: []postfixSetting{{Name: "smtp/inet/x", Value: "yes"}}},
		{Master: []postfixSetting{{Name: "disable_vrfy_command", Value: "yes"}}},
		{Master: []postfixSetting{{Name: "smtp/inet/x y", Value: "yes"}}},
	}
	for _, plan := range bad {
		assert.Error(t, plan.validate(), "%+v", plan)
	}

	env := newPostfixTestEnv(t, currentServerMain(), currentServerMaster())
	require.Error(t, env.h.apply(context.Background(), bad[0]))
	assert.Empty(t, env.f.calls)
}

// 屏蔽表已在使用、内容却要更新时（内网网段变了），不改配置也要 reload 才生效
func TestHardenPostfix_ReloadsWhenTheMapInUseChanges(t *testing.T) {
	env := newPostfixTestEnv(t, hardenedMain(), hardenedMaster())
	require.NoError(t, os.MkdirAll(env.h.confDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(env.h.confDir, port25EhloMapFile), []byte("# stale\n"), 0644))

	res, err := env.h.harden(context.Background())
	require.NoError(t, err)
	assert.Empty(t, res.Changed)
	assert.True(t, res.Reloaded)
	assert.Equal(t, 1, env.f.reloads)

	// 内容已经一致：不再 reload
	res, err = env.h.harden(context.Background())
	require.NoError(t, err)
	assert.False(t, res.Reloaded)
	assert.Equal(t, 1, env.f.reloads)
}

func TestPostmapQuery(t *testing.T) {
	ctx := context.Background()
	respond := func(out string, code int, err error) execFunc {
		return func(context.Context, ...string) (string, int, error) { return out, code, err }
	}

	result, found, err := postmapQuery(ctx, respond("silent-discard,auth\n", 0, nil), "192.0.2.1", testPort25Maps)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "silent-discard,auth", result)

	// postmap -q 找不到键：退出码 1、没有输出
	_, found, err = postmapQuery(ctx, respond("", 1, nil), "x", testPort25Maps)
	require.NoError(t, err)
	assert.False(t, found)

	// 查表失败时退出码同样是 1，靠输出区分
	_, _, err = postmapQuery(ctx, respond("postmap: fatal: open /x.cidr: No such file or directory\n", 1, nil), "x", "cidr:/x.cidr")
	assert.Error(t, err)

	// 有告警的“成功”也不算可用（比如表里有被跳过的坏规则）
	_, _, err = postmapQuery(ctx, respond("postmap: warning: cidr map /x.cidr, line 1: bad address pattern: skipping this rule\nsilent-discard\n", 0, nil), "x", "cidr:/x.cidr")
	assert.Error(t, err)

	_, _, err = postmapQuery(ctx, respond("", -1, errors.New("container not found")), "x", testPort25Maps)
	assert.Error(t, err)
}
