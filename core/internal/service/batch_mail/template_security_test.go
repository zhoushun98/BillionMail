package batch_mail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 模板里不能有读文件的函数：gview 自带的 include 能读出 .env、签名密钥等任意文件
func TestRenderTemplate_IncludeCannotReadFiles(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("TOP-SECRET-VALUE"), 0600))

	engine := NewTemplateEngine()
	contact := &entity.Contact{Email: "a@example.com"}

	for _, tpl := range []string{
		fmt.Sprintf(`<pre>{{ include %q . }}</pre>`, secretFile),
		fmt.Sprintf(`{{ include %q }}`, secretFile),
		fmt.Sprintf(`{{ dump . }}{{ include %q . }}`, secretFile),
	} {
		out, err := engine.RenderEmailTemplate(context.Background(), tpl, contact, nil, "")
		require.NoError(t, err)
		assert.NotContains(t, out, "TOP-SECRET-VALUE", "template: %s", tpl)
	}
}

// 联系人属性来自公开订阅表单，属于攻击者可控数据，只能作为数据输出，不能当模板执行
func TestRenderTemplate_AttribValueIsNotExecuted(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(secretFile, []byte("TOP-SECRET-VALUE"), 0600))

	payload := fmt.Sprintf(`{{ include %q . }}`, secretFile)
	contact := &entity.Contact{
		Email:   "a@example.com",
		Attribs: map[string]string{"name": payload},
	}

	engine := NewTemplateEngine()
	out, err := engine.RenderEmailTemplate(context.Background(), `Hello {{.Subscriber.name}}`, contact, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "Hello "+payload, out)
	assert.NotContains(t, out, "TOP-SECRET-VALUE")
}

// gview 所有实例共享同一个内容模板对象，并发渲染不同内容会串；每次渲染必须互不影响
func TestRenderTemplate_ConcurrentRendersDoNotMix(t *testing.T) {
	engine := NewTemplateEngine()

	var wg sync.WaitGroup
	errs := make(chan string, 400)
	for i := 0; i < 200; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			email := fmt.Sprintf("user%d@example.com", i)
			contact := &entity.Contact{Email: email}
			tpl := fmt.Sprintf("T%d:{{.Subscriber.Email}}", i)
			out, err := engine.RenderEmailTemplate(context.Background(), tpl, contact, nil, "")
			want := fmt.Sprintf("T%d:%s", i, email)
			if err != nil || out != want {
				errs <- fmt.Sprintf("got %q (err %v), want %q", out, err, want)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestRenderTemplate_MissingKeyRendersEmpty(t *testing.T) {
	engine := NewTemplateEngine()
	contact := &entity.Contact{Email: "a@example.com", Attribs: map[string]string{}}
	out, err := engine.RenderEmailTemplate(context.Background(), `[{{.Subscriber.nokey}}]`, contact, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "[]", out)
}

// 兼容 gview 的宽松比较与常用字符串函数，旧模板不因换引擎而失效
func TestRenderTemplate_GviewCompatibleFuncs(t *testing.T) {
	engine := NewTemplateEngine()
	contact := &entity.Contact{
		Email:   "a@example.com",
		Attribs: map[string]string{"age": "30", "name": "alice"},
	}
	tpl := `{{if eq .Subscriber.age "30"}}eq{{end}}|{{if gt .Subscriber.age 18}}adult{{end}}|{{toupper .Subscriber.name}}|{{.Subscriber.name | html}}|{{ UnsubscribeURL . }}`
	out, err := engine.RenderEmailTemplate(context.Background(), tpl, contact, nil, "https://mail.example.com/u?x=1")
	require.NoError(t, err)
	assert.Equal(t, "eq|adult|ALICE|alice|https://mail.example.com/u?x=1", out)
}

// 确认链接、重新订阅链接作为数据传入，由模板函数输出，URL 里的内容不会进入模板源码
func TestRenderTemplate_LinkFuncsUseDataNotSource(t *testing.T) {
	engine := NewTemplateEngine()
	contact := &entity.Contact{Email: "a@example.com"}
	links := map[string]string{
		"ConfirmURL":      "https://m.example.com/c?token={{ include \"/etc/passwd\" . }}",
		"ResubscribeLink": "https://m.example.com/r?x=1",
	}
	out, err := engine.RenderEmailTemplateWithLinks(context.Background(), `{{ ConfirmURL . }}|{{ ResubscribeLink . }}`, contact, links)
	require.NoError(t, err)
	assert.Equal(t, links["ConfirmURL"]+"|"+links["ResubscribeLink"], out)
	assert.False(t, strings.Contains(out, "root:"))
}
