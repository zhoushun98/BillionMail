package contact

import (
	"os"
	"testing"

	"billionmail-core/internal/service/public"
)

// TestMain 预置语言缓存：public.LangCtx 在没有请求上下文时会去数据库读默认语言，单测环境没有数据库。
func TestMain(m *testing.M) {
	public.SetCache("language", "en", 0)
	os.Exit(m.Run())
}
