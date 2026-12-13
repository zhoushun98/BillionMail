package askai

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 穿越型 chatId：core 工作目录是 /opt/billionmail/core，"../../vmail-data" 即全部邮箱数据
var traversalChatIds = []string{
	"../../vmail-data",
	"..",
	".",
	"",
	"../chat",
	"/etc",
	"..%2f..%2fvmail-data",
	"0190c5a8-1f2e-7abc-8def-0123456789ab/../..",
}

func TestRemoveChat_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	victim := filepath.Join(root, "vmail-data", "example.com", "user", "mail.eml")
	mustWriteFile(t, victim, "mail")
	supplierFile := filepath.Join(root, "conf", "supplier", "OpenAI", "config.json")
	mustWriteFile(t, supplierFile, "{}")
	chatKeep := filepath.Join(root, "conf", "chat", "0190c5a8-1f2e-7abc-8def-0123456789ab", "info.json")
	mustWriteFile(t, chatKeep, "{}")

	for _, chatId := range traversalChatIds {
		assert.Error(t, RemoveChat(chatId), "chatId=%q", chatId)
	}

	assert.FileExists(t, victim)
	assert.FileExists(t, supplierFile)
	assert.FileExists(t, chatKeep)
}

func TestRemoveChat_RemovesExistingChat(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)
	chatDir := filepath.Join(root, "conf", "chat", chatId)
	require.DirExists(t, chatDir)

	require.NoError(t, RemoveChat(chatId))
	assert.NoDirExists(t, chatDir)
	assert.DirExists(t, filepath.Join(root, "conf", "chat"))
}

func TestModifyHtml_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	// 与后台同源的静态目录：写进 code.html 就是存储型 XSS
	distDir := filepath.Join(root, "core", "public", "dist")
	require.NoError(t, os.MkdirAll(distDir, 0o755))

	for _, chatId := range []string{"../../core/public/dist", "../../vmail-data", ".."} {
		assert.Error(t, ModifyHtml(chatId, "<script>alert(1)</script>"), "chatId=%q", chatId)
	}
	assert.NoFileExists(t, filepath.Join(distDir, "code.html"))
	assert.NoFileExists(t, filepath.Join(root, "conf", "code.html"))
}

func TestModifyHtml_RequiresExistingChatDir(t *testing.T) {
	root := useTempWorkDir(t)
	chatId := GetUUID()

	assert.Error(t, ModifyHtml(chatId, "<p>x</p>"))
	assert.NoDirExists(t, filepath.Join(root, "conf", "chat", chatId))
}

func TestGetHtml_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	mustWriteFile(t, filepath.Join(root, "secret", "code.html"), "TOP-SECRET")

	html, err := GetHtml("../../secret")
	assert.Error(t, err)
	assert.NotContains(t, html, "TOP-SECRET")
}

func TestGetChatInfo_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	info, _ := json.Marshal(ChatInfo{ChatId: "x", Title: "TOP-SECRET"})
	mustWriteFile(t, filepath.Join(root, "secret", "info.json"), string(info))

	got, err := GetChatInfo("../../secret")
	assert.Error(t, err)
	assert.Nil(t, got)
}

func TestCopyChat_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	info, _ := json.Marshal(ChatInfo{ChatId: "../../secret", Title: "t"})
	mustWriteFile(t, filepath.Join(root, "secret", "info.json"), string(info))
	mustWriteFile(t, filepath.Join(root, "secret", "code.html"), "TOP-SECRET")

	newId, oldCode, err := CopyChat("../../secret", "example.com")
	assert.Error(t, err)
	assert.Empty(t, newId)
	assert.NotContains(t, oldCode, "TOP-SECRET")
}

func TestCopyChat_RejectsInvalidDomain(t *testing.T) {
	useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)

	_, _, err = CopyChat(chatId, "../../vmail-data")
	assert.Error(t, err)
}

func TestCopyChat_CopiesHtml(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)
	mustWriteFile(t, filepath.Join(root, "conf", "chat", chatId, "code.html"), "<p>hello</p>")

	newId, oldCode, err := CopyChat(chatId, "example.com")
	require.NoError(t, err)
	assert.Equal(t, "<p>hello</p>", oldCode)
	newFile := filepath.Join(root, "conf", "chat", newId, "code.html")
	assert.Equal(t, "<p>hello</p>", readFile(t, newFile))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, newFile))
}

func TestCreateChat_RejectsInvalidDomain(t *testing.T) {
	root := useTempWorkDir(t)

	for _, domain := range []string{"../../vmail-data", "..", "language", "ACCOUNT_ROLES_1"} {
		_, err := CreateChat(domain, 99, "tpl")
		assert.Error(t, err, "domain=%q", domain)
	}
	entries, _ := os.ReadDir(filepath.Join(root, "conf", "chat"))
	assert.Empty(t, entries)
}

func TestCreateChat_FilePermissions(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)

	chatDir := filepath.Join(root, "conf", "chat", chatId)
	assert.Equal(t, os.FileMode(0o755), fileMode(t, chatDir))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(chatDir, "config.json")))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(chatDir, "info.json")))

	list, err := GetChatList()
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, chatId, list[0].ChatId)
}
