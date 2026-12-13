package mail_service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testTrustedNetworks = "172.66.1.2/31 172.66.1.4/30 172.66.1.8/29 172.66.1.16/28 172.66.1.32/27 172.66.1.64/26 172.66.1.128/25"

func TestDovecotHardeningContent(t *testing.T) {
	content := dovecotHardeningContent(testNetwork())

	var settings []string
	for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		if !strings.HasPrefix(line, "#") {
			settings = append(settings, line)
		}
	}
	// 网关（172.66.1.1）不在信任范围里
	assert.Equal(t, []string{
		"disable_plaintext_auth = yes",
		"login_trusted_networks = " + testTrustedNetworks,
	}, settings)

	// 这个文件由 Dovecot 解析，只放 ASCII
	for _, r := range content {
		require.Less(t, r, rune(128))
	}
	assert.True(t, strings.HasSuffix(content, "\n"))
}

func TestParseDoveconfOutput(t *testing.T) {
	out := "doveconf: Warning: please set ssl_dh\n" +
		"disable_plaintext_auth = yes\n" +
		"login_trusted_networks = 172.66.1.2/31  172.66.1.4/30\n"
	assert.Equal(t, map[string]string{
		"disable_plaintext_auth": "yes",
		"login_trusted_networks": "172.66.1.2/31 172.66.1.4/30",
	}, parseDoveconfOutput(out))

	assert.Equal(t, map[string]string{"login_trusted_networks": ""}, parseDoveconfOutput("login_trusted_networks = \n"))
}

// fakeDovecot 模拟 dovecot 容器：doveconf 读的是 conf.d 里那个文件的当前内容
type fakeDovecot struct {
	t    *testing.T
	path string // 加固配置文件在 core 视角的路径

	doveconfFails bool   // 配置有语法错误
	overridden    bool   // conf.d 里有排在更后面的文件覆盖了这两项
	reloadFails   string // 第几次 reload 失败："first" / "all" / ""
	probeFn       func(call int) error

	calls   [][]string
	reloads int
	probes  int
}

func (f *fakeDovecot) run(_ context.Context, argv ...string) (string, int, error) {
	f.calls = append(f.calls, append([]string(nil), argv...))

	switch strings.Join(argv, " ") {
	case "doveconf disable_plaintext_auth login_trusted_networks":
		if f.doveconfFails {
			return "doveconf: Fatal: Error in configuration file /etc/dovecot/conf.d/99-billionmail-hardening.conf line 9: Unknown setting\n", 89, nil
		}
		if f.overridden {
			return "disable_plaintext_auth = no\nlogin_trusted_networks = \n", 0, nil
		}
		// 没有加固文件时是镜像默认值
		plain, trusted := "no", ""
		if data, err := os.ReadFile(f.path); err == nil {
			values := parseDoveconfOutput(string(data))
			plain, trusted = values["disable_plaintext_auth"], values["login_trusted_networks"]
		}
		return "disable_plaintext_auth = " + plain + "\nlogin_trusted_networks = " + trusted + "\n", 0, nil
	case "doveadm reload":
		f.reloads++
		if f.reloadFails == "all" || (f.reloadFails == "first" && f.reloads == 1) {
			return "doveadm: Error: reload failed\n", 75, nil
		}
		return "", 0, nil
	}

	f.t.Fatalf("unexpected command %q", argv)
	return "", 1, nil
}

func newDovecotTestEnv(t *testing.T) (*fakeDovecot, *dovecotHardener) {
	confDir := filepath.Join(t.TempDir(), "conf.d")
	require.NoError(t, os.MkdirAll(confDir, 0755))

	f := &fakeDovecot{t: t, path: filepath.Join(confDir, dovecotHardeningFile)}
	h := &dovecotHardener{
		run:     f.run,
		confDir: confDir,
		probe: func(context.Context) error {
			f.probes++
			if f.probeFn != nil {
				return f.probeFn(f.probes)
			}
			return nil
		},
	}
	return f, h
}

func TestHardenDovecot_AppliesThenIsIdempotent(t *testing.T) {
	ctx := context.Background()
	f, h := newDovecotTestEnv(t)

	changed, err := h.harden(ctx, testNetwork())
	require.NoError(t, err)
	assert.True(t, changed)

	data, err := os.ReadFile(f.path)
	require.NoError(t, err)
	assert.Equal(t, dovecotHardeningContent(testNetwork()), string(data))
	info, err := os.Stat(f.path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0644), info.Mode().Perm(), "dovecot 容器里的进程要能读到")

	assert.Equal(t, [][]string{
		{"doveconf", "disable_plaintext_auth", "login_trusted_networks"},
		{"doveadm", "reload"},
	}, f.calls)
	assert.Equal(t, 2, f.probes, "改动前确认基线一次，改动后自检一次")

	// 已加固：文件内容一致，什么都不做
	f.calls = nil
	changed, err = h.harden(ctx, testNetwork())
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Empty(t, f.calls)
	assert.Equal(t, 2, f.probes)
}

// 内网网段变了：重写文件并 reload
func TestHardenDovecot_RewritesWhenTheNetworkChanges(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	require.NoError(t, os.WriteFile(f.path, []byte("disable_plaintext_auth = yes\nlogin_trusted_networks = 10.0.0.0/24\n"), 0644))

	changed, err := h.harden(context.Background(), testNetwork())
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 1, f.reloads)

	data, err := os.ReadFile(f.path)
	require.NoError(t, err)
	assert.Contains(t, string(data), testTrustedNetworks)
}

// dovecot 还没起来时不动配置
func TestHardenDovecot_PostponedWhenBaselineIsUnhealthy(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	f.probeFn = func(int) error { return errors.New("dial tcp: connection refused") }

	changed, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.NotErrorIs(t, err, errRolledBack, "还没动配置，不算回滚，下次还要再试")
	assert.False(t, changed)
	_, statErr := os.Stat(f.path)
	assert.True(t, os.IsNotExist(statErr))
	assert.Empty(t, f.calls)
}

// 新配置让 doveconf 报错：Dovecot 下次重启会起不来，必须撤掉
func TestHardenDovecot_RemovesFileWhenConfigIsInvalid(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	f.doveconfFails = true

	changed, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "Unknown setting")
	assert.False(t, changed)
	_, statErr := os.Stat(f.path)
	assert.True(t, os.IsNotExist(statErr), "加固文件必须撤掉")
	assert.Equal(t, 1, f.reloads, "撤掉之后 reload，保证运行中的配置与磁盘一致")
}

// conf.d 里有排在更后面的文件把这两项覆盖了：加固没生效，不能假装成功
func TestHardenDovecot_ReportsWhenSettingsAreOverridden(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	f.overridden = true

	changed, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.False(t, changed)
	_, statErr := os.Stat(f.path)
	assert.True(t, os.IsNotExist(statErr))
}

// 改完之后内网也被禁用了明文登录（Webmail 会登不上）：恢复原状
func TestHardenDovecot_RollsBackWhenSelfCheckFails(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	f.probeFn = func(call int) error {
		if call == 1 {
			return nil
		}
		return errors.New("dovecot:143 refuses plaintext logins from the internal network")
	}

	changed, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "refuses plaintext logins")
	assert.False(t, changed)
	_, statErr := os.Stat(f.path)
	assert.True(t, os.IsNotExist(statErr))
	assert.Equal(t, 2, f.reloads, "写入后 reload 一次，恢复后再 reload 一次")
}

// 原来就有一份（旧网段的）加固文件时，回滚是恢复旧内容而不是删除
func TestHardenDovecot_RollbackRestoresPreviousContent(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	previous := "disable_plaintext_auth = yes\nlogin_trusted_networks = 10.0.0.0/24\n"
	require.NoError(t, os.WriteFile(f.path, []byte(previous), 0644))
	f.reloadFails = "first"

	changed, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.False(t, changed)

	data, readErr := os.ReadFile(f.path)
	require.NoError(t, readErr)
	assert.Equal(t, previous, string(data))
}

func TestHardenDovecot_ReportsWhenRestoreAlsoFails(t *testing.T) {
	f, h := newDovecotTestEnv(t)
	f.reloadFails = "all"

	_, err := h.harden(context.Background(), testNetwork())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRolledBack)
	assert.Contains(t, err.Error(), "RESTORING THE ORIGINAL CONFIGURATION ALSO FAILED")
	_, statErr := os.Stat(f.path)
	assert.True(t, os.IsNotExist(statErr), "文件本身已撤掉")
}
