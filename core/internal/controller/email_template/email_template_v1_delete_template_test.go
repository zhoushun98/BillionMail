package email_template

import (
	"context"
	"errors"
	"os"
	"testing"

	"billionmail-core/api/email_template/v1"
	"billionmail-core/internal/service/public"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain 预置语言缓存：public.LangCtx 在没有请求上下文时会去数据库读默认语言，单测环境没有数据库。
func TestMain(m *testing.M) {
	public.SetCache("language", "en", 0)
	os.Exit(m.Run())
}

func stubTemplateStore(t *testing.T, get func(ctx context.Context, id int) (*v1.EmailTemplate, error)) *bool {
	t.Helper()
	origGet, origDelete := getTemplate, deleteTemplate
	t.Cleanup(func() { getTemplate, deleteTemplate = origGet, origDelete })

	deleted := false
	getTemplate = get
	deleteTemplate = func(ctx context.Context, id int) error {
		deleted = true
		return nil
	}
	return &deleted
}

func TestDeleteTemplate_NotFoundDoesNotPanic(t *testing.T) {
	deleted := stubTemplateStore(t, func(ctx context.Context, id int) (*v1.EmailTemplate, error) {
		// 模板不存在时 service 返回 (nil, nil)
		return nil, nil
	})

	var res *v1.DeleteTemplateRes
	require.NotPanics(t, func() {
		res, _ = (&ControllerV1{}).DeleteTemplate(context.Background(), &v1.DeleteTemplateReq{Id: 404})
	})

	require.NotNil(t, res)
	assert.False(t, res.Success)
	assert.Equal(t, 400, res.Code)
	assert.False(t, *deleted)
}

func TestDeleteTemplate_LookupErrorIsReported(t *testing.T) {
	deleted := stubTemplateStore(t, func(ctx context.Context, id int) (*v1.EmailTemplate, error) {
		return nil, errors.New("db down")
	})

	res, _ := (&ControllerV1{}).DeleteTemplate(context.Background(), &v1.DeleteTemplateReq{Id: 1})

	require.NotNil(t, res)
	assert.False(t, res.Success)
	assert.Equal(t, 500, res.Code)
	assert.False(t, *deleted)
}
