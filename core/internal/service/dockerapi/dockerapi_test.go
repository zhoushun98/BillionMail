package docker

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/docker/docker/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFakeDockerAPI 用 httptest 模拟 Docker 守护进程，所有 API 请求都交给 handler
func newFakeDockerAPI(t *testing.T, handler http.HandlerFunc) *DockerAPI {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	cli, err := client.NewClientWithOpts(client.WithHost("tcp://"+srv.Listener.Addr().String()), client.WithVersion("1.45"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = cli.Close() })

	return &DockerAPI{client: cli, containers: make(map[string]bool)}
}

func TestStopAndRestartSendTimeoutInSeconds(t *testing.T) {
	var mu sync.Mutex
	timeouts := map[string]string{}

	dk := newFakeDockerAPI(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		timeouts[r.URL.Path] = r.URL.Query().Get("t")
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	require.NoError(t, dk.StopContainer(context.Background(), "abc"))
	require.NoError(t, dk.RestartContainer(context.Background(), "abc"))

	// 单位是秒：守护进程会再乘 time.Second，传纳秒数会溢出成负数导致立即 SIGKILL
	assert.Equal(t, "10", timeouts["/v1.45/containers/abc/stop"])
	assert.Equal(t, "10", timeouts["/v1.45/containers/abc/restart"])
}

func TestFindProjectContainer(t *testing.T) {
	pgsqlID := strings.Repeat("a1", 32)
	postfixID := strings.Repeat("b2", 32)
	listJSON := `[` +
		`{"Id":"` + pgsqlID + `","Names":["/billionmail-pgsql-billionmail-1"]},` +
		`{"Id":"` + postfixID + `","Names":["/billionmail-postfix-billionmail-1"]}` +
		`]`

	dk := newFakeDockerAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1.45/containers/json" {
			http.NotFound(w, r)
			return
		}
		// 只列出按本项目服务名过滤后的容器
		assert.Contains(t, r.URL.Query().Get("filters"), "postfix-billionmail")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, listJSON)
	})
	ctx := context.Background()

	ctnr, err := dk.FindProjectContainer(ctx, pgsqlID)
	require.NoError(t, err)
	assert.Equal(t, pgsqlID, ctnr.ID)

	ctnr, err = dk.FindProjectContainer(ctx, "billionmail-postfix-billionmail-1")
	require.NoError(t, err)
	assert.Equal(t, postfixID, ctnr.ID)

	ctnr, err = dk.FindProjectContainer(ctx, "/billionmail-postfix-billionmail-1")
	require.NoError(t, err)
	assert.Equal(t, postfixID, ctnr.ID)

	rejected := []string{
		"",
		"/",
		strings.Repeat("c3", 32), // 宿主机上其他容器
		pgsqlID[:12],             // 不接受 ID 前缀，避免歧义
		"postfix",
		"billionmail-postfix-billionmail",
	}
	for _, id := range rejected {
		_, err = dk.FindProjectContainer(ctx, id)
		assert.Error(t, err, "container id %q should be rejected", id)
	}
}
