package askai

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 注意：UploadImage / RemoveImage / AutoGetProjectInfo 在通过校验后会访问 CDN，
// 这里只覆盖不会出网的函数。

func TestProjectFunctions_RejectInvalidDomain(t *testing.T) {
	root := useTempWorkDir(t)
	victimDir := filepath.Join(root, "vmail-data")
	victimProject := `{"domain":"victim","status":true,"knowledge_base":[]}`
	mustWriteFile(t, filepath.Join(victimDir, "project.json"), victimProject)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "conf", "askai"), 0o755))

	for _, bad := range []string{"../../vmail-data", "..", "", "example.com/../../../vmail-data", "language", "a_b.com"} {
		_, err := ReadProjectConfig(bad)
		assert.Error(t, err, "ReadProjectConfig(%q)", bad)
		assert.Error(t, SaveProjectConfig(bad, ProjectConfig{}), "SaveProjectConfig(%q)", bad)
		assert.Error(t, Create(bad, nil), "Create(%q)", bad)
		_, err = GetBaseInfo(bad)
		assert.Error(t, err, "GetBaseInfo(%q)", bad)
		assert.Error(t, SetProjectStatus(bad, false), "SetProjectStatus(%q)", bad)
		assert.Error(t, ModifyBaseInfo(bad, "p", "", "", "", "", "", nil), "ModifyBaseInfo(%q)", bad)
		_, err = GetCompanyProfile(bad)
		assert.Error(t, err, "GetCompanyProfile(%q)", bad)
		assert.Error(t, ModifyCompanyProfile(bad, "x", "", "", "", "", ""), "ModifyCompanyProfile(%q)", bad)
		_, err = GetStyleConfig(bad)
		assert.Error(t, err, "GetStyleConfig(%q)", bad)
		assert.Error(t, ModifyStyleConfig(bad, "#000", "", "", "", "", "", "", ""), "ModifyStyleConfig(%q)", bad)
		_, err = GetSiteMap(bad)
		assert.Error(t, err, "GetSiteMap(%q)", bad)
		assert.Error(t, AddSiteMapNode(bad, "t", "/x"), "AddSiteMapNode(%q)", bad)
		assert.Error(t, RemoveSiteMapNode(bad, "/x"), "RemoveSiteMapNode(%q)", bad)
		_, err = GetFooter(bad)
		assert.Error(t, err, "GetFooter(%q)", bad)
		assert.Error(t, ModifyFooter(bad, "c", "d", ""), "ModifyFooter(%q)", bad)
		_, err = GetPrompt(bad)
		assert.Error(t, err, "GetPrompt(%q)", bad)
		assert.Error(t, ModifyPrompt(bad, "p"), "ModifyPrompt(%q)", bad)
		_, err = GetImages(bad)
		assert.Error(t, err, "GetImages(%q)", bad)
		assert.Error(t, ModifyImage(bad, "id", "alt", "tag"), "ModifyImage(%q)", bad)
		_, err = GetKnowledgeBaseList(bad)
		assert.Error(t, err, "GetKnowledgeBaseList(%q)", bad)
		assert.Error(t, CreateKnowledgeBaseFile(bad, "t", "c", ""), "CreateKnowledgeBaseFile(%q)", bad)
	}

	// 受害目录里不能多出任何文件/目录，原文件内容不变
	entries, err := os.ReadDir(victimDir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	assert.Equal(t, victimProject, readFile(t, filepath.Join(victimDir, "project.json")))
	// conf/askai 下也不能出现以非法名字建立的目录，conf 根目录不能被写入
	entries, err = os.ReadDir(filepath.Join(root, "conf", "askai"))
	require.NoError(t, err)
	assert.Empty(t, entries)
	entries, err = os.ReadDir(filepath.Join(root, "conf"))
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"askai", "chat", "supplier"}, names)
}

func TestKnowledgeBase_RejectsPathTraversalKid(t *testing.T) {
	root := useTempWorkDir(t)
	require.NoError(t, Create("example.com", []string{"https://example.com"}))
	victim := filepath.Join(root, "vmail-data", "victim.json")
	victimContent := `{"kid":"v","title":"t","content":"TOP-SECRET"}`
	mustWriteFile(t, victim, victimContent)

	for _, kid := range []string{"../../../../vmail-data/victim", "..", "", "../project", "/etc/passwd"} {
		kb, err := ReadKnowledgeBase("example.com", kid)
		assert.Error(t, err, "ReadKnowledgeBase kid=%q", kid)
		assert.NotContains(t, kb.Content, "TOP-SECRET")
		assert.Error(t, ModifyKnowledgeBaseFile("example.com", kid, "t", "c"), "Modify kid=%q", kid)
		assert.Error(t, RemoveKnowledgeBaseFile("example.com", kid), "Remove kid=%q", kid)
	}
	assert.Error(t, CreateKnowledgeBaseFile("example.com", "t", "c", "../../../../vmail-data/evil"))

	assert.Equal(t, victimContent, readFile(t, victim))
	assert.NoFileExists(t, filepath.Join(root, "vmail-data", "evil.json"))
	assert.FileExists(t, filepath.Join(root, "conf", "askai", "example.com", "project.json"))
}

func TestKnowledgeBase_Lifecycle(t *testing.T) {
	root := useTempWorkDir(t)
	require.NoError(t, Create("example.com", nil))
	require.NoError(t, CreateKnowledgeBaseFile("example.com", "Title", "Content", ""))
	// AutoGetProjectInfo 以 URL 的 md5 作为 kid
	urlKid := "0cc175b9c0f1b6a831c399e269772661"
	require.NoError(t, CreateKnowledgeBaseFile("example.com", "From URL", "Markdown", urlKid))

	list, err := GetKnowledgeBaseList("example.com")
	require.NoError(t, err)
	require.Len(t, list, 2)

	var uuidKid string
	for _, kb := range list {
		if kb.Kid != urlKid {
			uuidKid = kb.Kid
		}
	}
	require.Regexp(t, `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, uuidKid)
	kbFile := filepath.Join(root, "conf", "askai", "example.com", "knowledge", uuidKid+".json")
	assert.Equal(t, os.FileMode(0o644), fileMode(t, kbFile))

	require.NoError(t, ModifyKnowledgeBaseFile("example.com", uuidKid, "New", "New content"))
	kb, err := ReadKnowledgeBase("example.com", uuidKid)
	require.NoError(t, err)
	assert.Equal(t, "New content", kb.Content)

	require.NoError(t, RemoveKnowledgeBaseFile("example.com", uuidKid))
	require.NoError(t, RemoveKnowledgeBaseFile("example.com", urlKid))
	list, err = GetKnowledgeBaseList("example.com")
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestProjectConfig_PermissionsAndDefaults(t *testing.T) {
	root := useTempWorkDir(t)
	require.NoError(t, Create("mail.example.com", []string{"example.com"}))

	dir := filepath.Join(root, "conf", "askai", "mail.example.com")
	assert.Equal(t, os.FileMode(0o755), fileMode(t, dir))
	assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(dir, "project.json")))

	cfg, err := ReadProjectConfig("mail.example.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"http://example.com"}, cfg.Urls)

	_, err = GetCompanyProfile("mail.example.com")
	require.NoError(t, err)
	_, err = GetStyleConfig("mail.example.com")
	require.NoError(t, err)
	_, err = GetFooter("mail.example.com")
	require.NoError(t, err)
	_, err = GetPrompt("mail.example.com")
	require.NoError(t, err)
	require.NoError(t, AddSiteMapNode("mail.example.com", "Home", "/"))
	require.NoError(t, ModifyImage("mail.example.com", "none", "alt", "tag"))
	for _, name := range []string{"company_profile.json", "style_config.json", "footer_config.json", "prompt_config.json", "sitemap.json", "images.json"} {
		assert.Equal(t, os.FileMode(0o644), fileMode(t, filepath.Join(dir, name)), name)
	}
}
