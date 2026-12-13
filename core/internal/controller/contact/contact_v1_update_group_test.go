package contact

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"billionmail-core/api/contact/v1"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/guid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupUpdateData_RenameKeepsOptInSettings(t *testing.T) {
	// 前端重命名分组只提交 {group_id, name}
	req := &v1.UpdateGroupReq{GroupId: 3, Name: "VIP"}
	params := map[string]interface{}{"group_id": 3, "name": "VIP"}

	data := groupUpdateData(req, params)

	assert.Equal(t, "VIP", data["name"])
	assert.NotContains(t, data, "double_optin", "没传 double_optin 时不能写成 0")
	assert.NotContains(t, data, "send_welcome_email", "没传 send_welcome_email 时不能写成 0")
}

func TestGroupUpdateData_ExplicitSwitchesAreApplied(t *testing.T) {
	t.Run("显式关闭", func(t *testing.T) {
		req := &v1.UpdateGroupReq{GroupId: 3, DoubleOptin: 0, SendWelcomeEmail: 0}
		params := map[string]interface{}{"group_id": 3, "double_optin": 0, "send_welcome_email": 0}

		data := groupUpdateData(req, params)

		assert.Equal(t, 0, data["double_optin"])
		assert.Equal(t, 0, data["send_welcome_email"])
	})

	t.Run("显式打开", func(t *testing.T) {
		req := &v1.UpdateGroupReq{GroupId: 3, DoubleOptin: 1, SendWelcomeEmail: 1, WelcomeSubject: "Hi"}
		params := map[string]interface{}{"group_id": 3, "double_optin": 1, "send_welcome_email": 1, "welcome_subject": "Hi"}

		data := groupUpdateData(req, params)

		assert.Equal(t, 1, data["double_optin"])
		assert.Equal(t, 1, data["send_welcome_email"])
		assert.Equal(t, "Hi", data["welcome_subject"])
	})

	t.Run("参数名大小写或分隔符不同也能识别（与 GoFrame 映射结构体字段的规则一致）", func(t *testing.T) {
		req := &v1.UpdateGroupReq{GroupId: 3, DoubleOptin: 1}
		params := map[string]interface{}{"group_id": 3, "doubleOptin": 1}

		data := groupUpdateData(req, params)

		assert.Equal(t, 1, data["double_optin"])
		assert.NotContains(t, data, "send_welcome_email")
	})
}

func TestGroupUpdateData_OnlyGroupIdHasNothingToUpdate(t *testing.T) {
	req := &v1.UpdateGroupReq{GroupId: 3}
	assert.Empty(t, groupUpdateData(req, map[string]interface{}{"group_id": 3}))
}

// 前端用 JSON 提交，确认 GetRequestMap 能看到 JSON 请求体里的键（判断“传没传”依赖这一点）
func TestRequestHasKey_SeesJSONBodyKeys(t *testing.T) {
	s := g.Server(guid.S())
	s.SetDumpRouterMap(false)
	s.SetLogStdout(false)
	s.SetAddr("127.0.0.1:0")
	s.BindHandler("POST:/probe", func(r *ghttp.Request) {
		params := r.GetRequestMap()
		r.Response.Writef("%v,%v", requestHasKey(params, "double_optin"), requestHasKey(params, "send_welcome_email"))
	})
	require.NoError(t, s.Start())
	t.Cleanup(func() { _ = s.Shutdown() })
	time.Sleep(100 * time.Millisecond)
	url := fmt.Sprintf("http://127.0.0.1:%d/probe", s.GetListenedPort())

	post := func(body string) string {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Post(url, "application/json", strings.NewReader(body))
		require.NoError(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	assert.Equal(t, "false,false", post(`{"group_id":3,"name":"VIP"}`))
	assert.Equal(t, "true,true", post(`{"group_id":3,"double_optin":0,"send_welcome_email":0}`))
}
