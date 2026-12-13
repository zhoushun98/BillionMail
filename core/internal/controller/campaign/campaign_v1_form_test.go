package campaign

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/guid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startCampaignServer 按 cmd.go 的方式把 campaign 控制器绑到 "/" 组（无 JWT）
func startCampaignServer(t *testing.T) string {
	t.Helper()
	s := g.Server(guid.S())
	s.SetDumpRouterMap(false)
	s.SetLogStdout(false)
	s.SetAddr("127.0.0.1:0")
	s.Group("/", func(group *ghttp.RouterGroup) {
		group.Bind(NewV1())
	})
	require.NoError(t, s.Start())
	t.Cleanup(func() { _ = s.Shutdown() })
	time.Sleep(100 * time.Millisecond)
	return fmt.Sprintf("http://127.0.0.1:%d", s.GetListenedPort())
}

func TestSubscriptionFormIsDisabled(t *testing.T) {
	base := startCampaignServer(t)
	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("GET 不再列出分组", func(t *testing.T) {
		resp, err := client.Get(base + "/subscription/form")
		require.NoError(t, err)
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)

		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
		assert.NotContains(t, string(body), "group_ids")
		assert.NotContains(t, string(body), "csrf")
	})

	t.Run("POST 不再把邮箱加进分组", func(t *testing.T) {
		form := url.Values{
			"email":     {"victim@example.com"},
			"name":      {"<script>alert(1)</script>"},
			"group_ids": {"1"},
			"token":     {"anything"},
		}
		resp, err := client.Post(base+"/subscription/form", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)

		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	})
}
