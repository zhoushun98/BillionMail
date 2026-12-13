package askai

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"billionmail-core/internal/service/public"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSafeJoin(t *testing.T) {
	base := "../conf/chat"
	ok := []struct {
		elems []string
		want  string
	}{
		{[]string{"abc"}, "../conf/chat/abc"},
		{[]string{"abc", "code.html"}, "../conf/chat/abc/code.html"},
		{[]string{"a/b"}, "../conf/chat/a/b"},
		// 编码后的点不会被文件系统解码，只是普通文件名，仍在 base 内
		{[]string{"%2e%2e"}, "../conf/chat/%2e%2e"},
		{[]string{"..%2f..%2fvmail-data"}, "../conf/chat/..%2f..%2fvmail-data"},
		{[]string{"..foo"}, "../conf/chat/..foo"},
		// Linux 下反斜杠不是分隔符，同样只是普通文件名
		{[]string{`..\..\vmail-data`}, `../conf/chat/..\..\vmail-data`},
	}
	for _, tc := range ok {
		got, err := safeJoin(base, tc.elems...)
		require.NoError(t, err, "elems=%q", tc.elems)
		assert.Equal(t, tc.want, got, "elems=%q", tc.elems)
	}

	bad := [][]string{
		{},
		{""},
		{"abc", ""},
		{"."},
		{".."},
		{"../../vmail-data"},
		{"abc/../.."},
		{"abc", "..", ".."},
		{"/etc/passwd"},
		{"abc", "/etc/passwd"},
		// 前缀相同的兄弟目录（../conf/chat2）不能被当成在 base 内
		{"../chat2"},
		{"a/../../chat2/x"},
	}
	for _, elems := range bad {
		_, err := safeJoin(base, elems...)
		assert.Error(t, err, "elems=%q", elems)
	}

	_, err := safeJoin("", "abc")
	assert.Error(t, err)

	// 绝对路径 base 同样适用
	absBase := t.TempDir()
	got, err := safeJoin(absBase, "x", "y.json")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(absBase, "x", "y.json"), got)
	_, err = safeJoin(absBase, "..", filepath.Base(absBase)+"2")
	assert.Error(t, err)
}

func TestValidateChatId(t *testing.T) {
	for _, id := range []string{GetUUID(), GetUUID(), "0190c5a8-1f2e-7abc-8def-0123456789ab"} {
		assert.NoError(t, validateChatId(id), id)
	}
	for _, id := range []string{
		"", ".", "..", "../../vmail-data", "/etc", "%2e%2e", "..%2f..%2f",
		"0190C5A8-1F2E-7ABC-8DEF-0123456789AB",          // GetUUID 只产生小写
		"0190c5a8-1f2e-7abc-8def-0123456789ab/../..",    // 合法前缀 + 穿越
		"0190c5a8-1f2e-7abc-8def-0123456789a",           // 少一位
		"0190c5a8-1f2e-7abc-8def-0123456789abc",         // 多一位
		"0190c5a81f2e7abc8def0123456789ab",              // 无连字符
		"0190c5a8-1f2e-7abc-8def-0123456789ab\n",        // 换行
		"0190c5a8-1f2e-7abc-8def-0123456789a\x00",       // NUL
		` 0190c5a8-1f2e-7abc-8def-0123456789ab`,         // 前导空格
		`..\..\0190c5a8-1f2e-7abc-8def-0123456789ab`,    // 反斜杠
		"{0190c5a8-1f2e-7abc-8def-0123456789ab}",        // 带括号
		"urn:uuid:0190c5a8-1f2e-7abc-8def-0123456789ab", // URN 形式
	} {
		assert.Error(t, validateChatId(id), "%q", id)
	}
}

func TestValidateKid(t *testing.T) {
	for _, kid := range []string{GetUUID(), public.Md5("https://example.com"), "0cc175b9c0f1b6a831c399e269772661"} {
		assert.NoError(t, validateKid(kid), kid)
	}
	for _, kid := range []string{
		"", ".", "..", "../project", "../../../../vmail-data/victim", "/etc/passwd",
		"0CC175B9C0F1B6A831C399E269772661", // public.Md5 只产生小写
		"0cc175b9c0f1b6a831c399e26977266",  // 31 位
		"0cc175b9c0f1b6a831c399e269772661/..",
		"0cc175b9c0f1b6a831c399e269772661.json",
		"%2e%2e%2fproject",
	} {
		assert.Error(t, validateKid(kid), "%q", kid)
	}
}

func TestValidateSupplierName(t *testing.T) {
	// 仓库内置供应商目录名，以及前端不限制输入时用户可能起的常见名字
	for _, name := range []string{
		"OpenAI", "Anthropic", "DeepSeek", "Gemini", "Grok", "Kimi", "openai",
		"my-llm", "my_llm2", "x.ai", "Azure OpenAI", "通义千问", "A",
		strings.Repeat("a", 64),
	} {
		assert.NoError(t, validateSupplierName(name), "%q", name)
	}
	for _, name := range []string{
		"", ".", "..", "...", "../x", "../../vmail-data", "a/b", `a\b`, `..\..\x`, "/etc",
		"template", "Template", "TEMPLATE", // 与内置模板目录同名，删除它会删光全部内置模板
		".hidden", "a..b", "a.", "-a", "a-", " a", "a ",
		"%2e%2e", "a%2fb", "a\x00b", "a\nb", "a\tb", "a:b", "a*b",
		strings.Repeat("a", 65),
	} {
		assert.Error(t, validateSupplierName(name), "%q", name)
	}
}

func TestValidateDomain(t *testing.T) {
	for _, d := range []string{
		"example.com", "mail.example.com", "EXAMPLE.COM", "a-b.example.co.uk",
		"xn--fiqs8s.cn", "1.example.com", strings.Repeat("a", 63) + ".com",
	} {
		assert.NoError(t, validateDomain(d), "%q", d)
	}
	for _, d := range []string{
		"", ".", "..", "../../vmail-data", "/etc", "example.com/..", "example.com/../../x",
		// 单段名字：会和其他模块的全局缓存键（language、ACCOUNT_ROLES_<id> 等）撞名
		"language", "localhost", "ACCOUNT_ROLES_1",
		"example..com", ".example.com", "example.com.", "-a.com", "a-.com",
		"exa mple.com", "a_b.com", "例子.com", "%2e%2e", "example.com%2f..",
		`example.com\..`, "example.com\x00", "example.com:80",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 127) + "com", // 总长 257 > 253
	} {
		assert.Error(t, validateDomain(d), "%q", d)
	}
}

func TestPathHelpers_StayInsideBase(t *testing.T) {
	chatId := GetUUID()
	p, err := chatPath(chatId, "code.html")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(CHAT_CONFIG_PATH, chatId, "code.html"), p)
	_, err = chatPath("../../vmail-data")
	assert.Error(t, err)
	// chatId 合法也不能通过后续参数跳出 chat 目录
	_, err = chatPath(chatId, "..", "..", "x")
	assert.Error(t, err)

	p, err = supplierPath("OpenAI", "config.json")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(SUPPLIER_CONFIG_PATH, "OpenAI", "config.json"), p)
	_, err = supplierPath("../../vmail-data")
	assert.Error(t, err)

	p, err = projectPath("example.com", "project.json")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(PRODUCT_CONFIG_PATH, "example.com", "project.json"), p)
	_, err = projectPath("..", "project.json")
	assert.Error(t, err)

	kid := GetUUID()
	p, err = knowledgeFilePath("example.com", kid)
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(PRODUCT_CONFIG_PATH, "example.com", "knowledge", kid+".json"), p)
	_, err = knowledgeFilePath("example.com", "../../../x")
	assert.Error(t, err)
	_, err = knowledgeFilePath("../x", kid)
	assert.Error(t, err)
}

func TestWriteFileMode_TightensExistingFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(file, []byte("old"), 0o777))
	require.NoError(t, os.Chmod(file, 0o777))

	require.NoError(t, writeFileMode(file, []byte("new"), secretFilePerm))
	assert.Equal(t, os.FileMode(0o600), fileMode(t, file))
	assert.Equal(t, "new", readFile(t, file))
}
