package askai

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRemoveSupplier_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	victim := filepath.Join(root, "vmail-data", "example.com", "user", "mail.eml")
	mustWriteFile(t, victim, "mail")
	tplFile := filepath.Join(root, "conf", "supplier", "template", "OpenAI", "config.json")
	mustWriteFile(t, tplFile, "{}")
	chatFile := filepath.Join(root, "conf", "chat", "0190c5a8-1f2e-7abc-8def-0123456789ab", "info.json")
	mustWriteFile(t, chatFile, "{}")

	for _, name := range []string{
		"../../vmail-data", "..", ".", "", "template", "Template", "../chat",
		"OpenAI/../..", `..\..\vmail-data`, "/etc",
	} {
		assert.Error(t, RemoveSupplier(name), "supplierName=%q", name)
	}

	assert.FileExists(t, victim)
	assert.FileExists(t, tplFile)
	assert.FileExists(t, chatFile)
}

func TestRemoveSupplier_BuiltinProtectedAndCustomRemovable(t *testing.T) {
	root := useTempWorkDir(t)
	mustWriteFile(t, filepath.Join(root, "conf", "supplier", "template", "OpenAI", "config.json"), "{}")
	builtin := filepath.Join(root, "conf", "supplier", "OpenAI", "config.json")
	mustWriteFile(t, builtin, "{}")
	require.NoError(t, AddSupplier("My LLM", "my-llm", "http://127.0.0.1:11434/v1", "sk-test"))

	assert.Error(t, RemoveSupplier("OpenAI"))
	assert.FileExists(t, builtin)

	require.NoError(t, RemoveSupplier("my-llm"))
	assert.NoDirExists(t, filepath.Join(root, "conf", "supplier", "my-llm"))
}

func TestAddSupplier_RejectsPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)

	for _, name := range []string{"../../evil", "../evil", "a/b", "template", ".."} {
		assert.Error(t, AddSupplier("Evil", name, "http://127.0.0.1", "sk"), "supplierName=%q", name)
	}
	assert.NoDirExists(t, filepath.Join(root, "evil"))
	assert.NoDirExists(t, filepath.Join(root, "conf", "evil"))
	assert.NoDirExists(t, filepath.Join(root, "conf", "supplier", "a"))
	assert.NoFileExists(t, filepath.Join(root, "conf", "supplier", "template", "config.json"))
}

func TestSupplierFunctions_RejectPathTraversal(t *testing.T) {
	root := useTempWorkDir(t)
	// 伪造一个「供应商目录」在 conf/supplier 之外，验证读、改都不会落到它上面
	victimDir := filepath.Join(root, "victim")
	victimConfig := `{"supplierName":"victim","baseUrl":"http://127.0.0.1:1","apiKey":"sk-victim","status":true}`
	victimModels := `[{"modelId":"m1","title":"t","status":true,"max_tokens":100}]`
	mustWriteFile(t, filepath.Join(victimDir, "config.json"), victimConfig)
	mustWriteFile(t, filepath.Join(victimDir, "models.json"), victimModels)

	bad := "../../victim"
	cfg, err := ReadSupplierConfig(bad)
	assert.Error(t, err)
	assert.Nil(t, cfg)
	cfg, err = GetSupplierConfig(bad)
	assert.Error(t, err)
	assert.Nil(t, cfg)
	assert.Empty(t, GetModelList(bad))
	assert.Nil(t, GetModelInfo(bad, "m1"))
	assert.Empty(t, Models(bad))
	assert.Error(t, SetSupplierConfig(bad, "http://evil", "sk-evil"))
	assert.Error(t, SetSupplierStatus(bad, false))
	assert.Error(t, AddModel(bad, "t", "m2", 100, []string{"llm"}))
	assert.Error(t, SetModelStatus(bad, "m1", false))
	assert.Error(t, SetModelTitle(bad, "m1", "x"))
	assert.Error(t, SetModelCapability(bad, "m1", []string{"x"}))
	assert.Error(t, ModifyModel(bad, "m1", 1, []string{"x"}, "x"))
	assert.Error(t, RemoveModel(bad, "m1"))

	assert.Equal(t, victimConfig, readFile(t, filepath.Join(victimDir, "config.json")))
	assert.Equal(t, victimModels, readFile(t, filepath.Join(victimDir, "models.json")))
}

func TestSupplierFiles_Permissions(t *testing.T) {
	root := useTempWorkDir(t)
	require.NoError(t, AddSupplier("My LLM", "my-llm", "http://127.0.0.1:11434/v1", "sk-test"))

	dir := filepath.Join(root, "conf", "supplier", "my-llm")
	configFile := filepath.Join(dir, "config.json")
	assert.Equal(t, os.FileMode(0o755), fileMode(t, dir))
	assert.Equal(t, os.FileMode(0o600), fileMode(t, configFile), "含 apiKey 的 config.json 只允许属主读写")

	// 旧版本以 0777 写入的 config.json，再次保存时应被收紧
	require.NoError(t, os.Chmod(configFile, 0o777))
	require.NoError(t, SetSupplierConfig("my-llm", "http://127.0.0.1:11434/v1", "sk-new"))
	assert.Equal(t, os.FileMode(0o600), fileMode(t, configFile))

	require.NoError(t, AddModel("my-llm", "Model", "m1", 1000, []string{"llm"}))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(dir, "models.json")))
	models := GetModelList("my-llm")
	require.Len(t, models, 1)
	assert.Equal(t, "m1", models[0].ModelId)
}

func TestSyncTemplateToConfig_Permissions(t *testing.T) {
	root := useTempWorkDir(t)
	t.Cleanup(func() { IsSyncTemplateToConfig = false })
	IsSyncTemplateToConfig = false
	tplDir := filepath.Join(root, "conf", "supplier", "template", "OpenAI")
	mustWriteFile(t, filepath.Join(tplDir, "config.json"), `{"supplierName":"OpenAI","supplierTitle":"OpenAI","sort":1}`)
	mustWriteFile(t, filepath.Join(tplDir, "models.json"), `[]`)
	mustWriteFile(t, filepath.Join(tplDir, "embedding.json"), `[]`)
	// 旧版本留下的、权限过宽的自定义供应商配置
	legacy := filepath.Join(root, "conf", "supplier", "legacy", "config.json")
	mustWriteFile(t, legacy, `{"supplierName":"legacy","apiKey":"sk-legacy"}`)
	require.NoError(t, os.Chmod(legacy, 0o755))

	list := List()
	require.NotEmpty(t, list)

	dst := filepath.Join(root, "conf", "supplier", "OpenAI")
	assert.Equal(t, os.FileMode(0o755), fileMode(t, dst))
	assert.Equal(t, os.FileMode(0o600), fileMode(t, filepath.Join(dst, "config.json")))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(dst, "models.json")))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(dst, "embedding.json")))
	assert.Equal(t, os.FileMode(0o600), fileMode(t, legacy))
}
