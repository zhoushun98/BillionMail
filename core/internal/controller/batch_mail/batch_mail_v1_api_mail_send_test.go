package batch_mail

import (
	"context"
	"errors"
	"os"
	"testing"

	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/public"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain 预置语言缓存：public.LangCtx 在没有请求上下文时会去数据库读默认语言，单测环境没有数据库。
func TestMain(m *testing.M) {
	public.SetCache("language", "en", 0)
	os.Exit(m.Run())
}

func TestResolveApiAddresser(t *testing.T) {
	const bound = "news@example.com"

	tests := []struct {
		name      string
		requested string
		want      string
		wantOK    bool
	}{
		{"未指定时用模板绑定的发件人", "", bound, true},
		{"只有空白也视为未指定", "   ", bound, true},
		{"与模板一致", bound, bound, true},
		{"大小写和首尾空白不影响比较", "  News@Example.COM ", bound, true},
		{"同域其他邮箱被拒", "admin@example.com", "", false},
		{"其他托管域名被拒", "news@other-hosted.com", "", false},
		{"前缀相同也被拒", "news@example.com.evil.com", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := resolveApiAddresser(bound, tt.requested)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestApiKeyExpired(t *testing.T) {
	const now = int64(1_700_000_000)

	tests := []struct {
		name string
		tpl  entity.ApiTemplates
		want bool
	}{
		{"0 表示永不过期", entity.ApiTemplates{ExpireTime: 0, LastKeyUpdateTime: 1}, false},
		{"负数同样视为永不过期", entity.ApiTemplates{ExpireTime: -1, LastKeyUpdateTime: 1}, false},
		{"有效期内", entity.ApiTemplates{ExpireTime: 3600, LastKeyUpdateTime: int(now) - 60}, false},
		{"恰好到期那一秒仍有效", entity.ApiTemplates{ExpireTime: 3600, LastKeyUpdateTime: int(now) - 3600}, false},
		{"已过期", entity.ApiTemplates{ExpireTime: 3600, LastKeyUpdateTime: int(now) - 3601}, true},
		{"没有签发时间又设了有效期时按过期处理", entity.ApiTemplates{ExpireTime: 3600, LastKeyUpdateTime: 0}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tpl := tt.tpl
			assert.Equal(t, tt.want, apiKeyExpired(&tpl, now))
		})
	}
}

// fakeWhitelist 模拟 api_ip_whitelist 计数查询
type fakeWhitelist struct {
	ips      []string
	allErr   error
	ipErr    error
	ipCalled bool
}

func (f *fakeWhitelist) query() ipWhitelistQuery {
	return ipWhitelistQuery{
		countAll: func(ctx context.Context, apiId int) (int, error) {
			if f.allErr != nil {
				return 0, f.allErr
			}
			return len(f.ips), nil
		},
		countIP: func(ctx context.Context, apiId int, ip string) (int, error) {
			f.ipCalled = true
			if f.ipErr != nil {
				return 0, f.ipErr
			}
			n := 0
			for _, v := range f.ips {
				if v == ip {
					n++
				}
			}
			return n, nil
		},
	}
}

func TestCheckClientIP(t *testing.T) {
	ctx := context.Background()
	dbErr := errors.New("connection refused")

	t.Run("没配白名单时放行", func(t *testing.T) {
		f := &fakeWhitelist{}
		assert.NoError(t, f.query().check(ctx, 1, "203.0.113.9"))
	})

	t.Run("命中白名单放行", func(t *testing.T) {
		f := &fakeWhitelist{ips: []string{"198.51.100.1", "203.0.113.9"}}
		assert.NoError(t, f.query().check(ctx, 1, "203.0.113.9"))
	})

	t.Run("不在白名单拒绝", func(t *testing.T) {
		f := &fakeWhitelist{ips: []string{"198.51.100.1"}}
		assert.Error(t, f.query().check(ctx, 1, "203.0.113.9"))
	})

	t.Run("白名单计数查询出错时拒绝而不是放行", func(t *testing.T) {
		f := &fakeWhitelist{allErr: dbErr}
		assert.Error(t, f.query().check(ctx, 1, "203.0.113.9"))
	})

	t.Run("按 IP 查询出错时拒绝", func(t *testing.T) {
		f := &fakeWhitelist{ips: []string{"203.0.113.9"}, ipErr: dbErr}
		assert.Error(t, f.query().check(ctx, 1, "203.0.113.9"))
	})

	t.Run("配了白名单但取不到客户端 IP 时拒绝", func(t *testing.T) {
		f := &fakeWhitelist{ips: []string{"203.0.113.9"}}
		assert.Error(t, f.query().check(ctx, 1, ""))
		assert.False(t, f.ipCalled, "空 IP 不应该再去按 IP 计数")
	})
}

// stubRecipientStore 替换掉入队时写联系人表的函数
func stubRecipientStore(t *testing.T, add func(ctx context.Context, email string, groupId int) (*entity.Contact, error), legacy func(ctx context.Context, email string, apiId int) (entity.Contact, error)) {
	t.Helper()
	origAdd, origLegacy := addContactToGroup, ensureLegacyApiGroupContact
	t.Cleanup(func() {
		addContactToGroup, ensureLegacyApiGroupContact = origAdd, origLegacy
	})
	if add != nil {
		addContactToGroup = add
	}
	if legacy != nil {
		ensureLegacyApiGroupContact = legacy
	}
}

func TestEnsureApiRecipient(t *testing.T) {
	ctx := context.Background()
	boundTpl := &entity.ApiTemplates{Id: 5, GroupId: 7}
	legacyTpl := &entity.ApiTemplates{Id: 5, GroupId: 0}

	t.Run("已在 API 分组退订的收件人拒绝入队", func(t *testing.T) {
		var gotGroup int
		stubRecipientStore(t, func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
			gotGroup = groupId
			return &entity.Contact{Id: 3, Email: email, GroupId: groupId, Active: 0}, nil
		}, nil)

		err := ensureApiRecipient(ctx, boundTpl, "user@example.com")
		assert.ErrorIs(t, err, errRecipientUnsubscribed)
		assert.Equal(t, 7, gotGroup)
	})

	t.Run("订阅中的收件人放行", func(t *testing.T) {
		stubRecipientStore(t, func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
			return &entity.Contact{Id: 3, Email: email, GroupId: groupId, Active: 1}, nil
		}, nil)

		assert.NoError(t, ensureApiRecipient(ctx, boundTpl, "user@example.com"))
	})

	t.Run("写联系人出错时返回错误", func(t *testing.T) {
		stubRecipientStore(t, func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
			return nil, errors.New("db down")
		}, nil)

		assert.Error(t, ensureApiRecipient(ctx, boundTpl, "user@example.com"))
	})

	t.Run("未绑定分组时走自动分组逻辑并透传退订错误", func(t *testing.T) {
		var gotApi int
		stubRecipientStore(t, func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
			t.Fatal("未绑定分组时不应该写指定分组")
			return nil, nil
		}, func(ctx context.Context, email string, apiId int) (entity.Contact, error) {
			gotApi = apiId
			return entity.Contact{}, errRecipientUnsubscribed
		})

		assert.ErrorIs(t, ensureApiRecipient(ctx, legacyTpl, "user@example.com"), errRecipientUnsubscribed)
		assert.Equal(t, 5, gotApi)
	})
}

func TestMaxApiBatchRecipients(t *testing.T) {
	require.Equal(t, 1000, maxApiBatchRecipients)
}
