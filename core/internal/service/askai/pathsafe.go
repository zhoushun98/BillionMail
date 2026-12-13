package askai

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// askai 的 chat / supplier / project 目录名都直接来自请求参数。core 容器挂载了 conf、vmail-data 等目录，
// 一旦路径穿越就能删改任意数据，所以：先按各标识的实际生成格式做白名单校验，再用 safeJoin 拼接，
// 确保最终路径仍在对应的基目录内。

const (
	dirPerm  os.FileMode = 0o755
	filePerm os.FileMode = 0o644
	// supplier 的 config.json 含 apiKey，只允许属主读写
	secretFilePerm os.FileMode = 0o600
)

var (
	errUnsafePath          = errors.New("unsafe path")
	errInvalidChatId       = errors.New("invalid chat id")
	errInvalidKid          = errors.New("invalid knowledge base file id")
	errInvalidSupplierName = errors.New("invalid supplier name")
	errInvalidDomain       = errors.New("invalid domain")
)

var (
	// GetUUID 生成的标准小写 UUID 字符串
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// public.Md5 生成的 32 位小写十六进制（AutoGetProjectInfo 用 URL 的 md5 作为 kid）
	md5HexPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// 供应商名：首尾为字母或数字，中间可含空格 . _ -，最长 64 个字符。
	// 内置供应商名都是字母；前端对该字段不做限制，放宽到 Unicode 字母以兼容已有的自定义名字。
	supplierNamePattern = regexp.MustCompile(`^[\p{L}\p{N}](?:[\p{L}\p{N} ._-]{0,62}[\p{L}\p{N}])?$`)
	// 主机名中的一段：1-63 位字母数字和连字符，首尾不能是连字符
	hostnameLabelPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// validateChatId chatId 必须是 GetUUID 生成的格式。
func validateChatId(chatId string) error {
	if !uuidPattern.MatchString(chatId) {
		return errInvalidChatId
	}
	return nil
}

// validateKid 知识库文件 id 只能是 GetUUID 或 URL 的 md5。
func validateKid(kid string) error {
	if !uuidPattern.MatchString(kid) && !md5HexPattern.MatchString(kid) {
		return errInvalidKid
	}
	return nil
}

// validateSupplierName 禁止路径分隔符、".." 以及与内置模板目录同名的 "template"。
func validateSupplierName(name string) error {
	if !supplierNamePattern.MatchString(name) || strings.Contains(name, "..") || strings.EqualFold(name, "template") {
		return errInvalidSupplierName
	}
	return nil
}

// validateDomain 项目目录名必须是至少两段的合法主机名。
// 单段名字一律拒绝，避免 "language" 之类的目录名被定时任务当成全局缓存键使用。
func validateDomain(domain string) error {
	if domain == "" || len(domain) > 253 {
		return errInvalidDomain
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errInvalidDomain
	}
	for _, label := range labels {
		if !hostnameLabelPattern.MatchString(label) {
			return errInvalidDomain
		}
	}
	return nil
}

// safeJoin 拼接并 Clean 路径，再用 filepath.Rel 确认结果严格位于 base 之内（不能等于 base 本身），
// 否则返回错误。空片段和绝对路径片段直接拒绝。
func safeJoin(base string, elems ...string) (string, error) {
	if base == "" || len(elems) == 0 {
		return "", errUnsafePath
	}
	for _, elem := range elems {
		if elem == "" || filepath.IsAbs(elem) {
			return "", errUnsafePath
		}
	}
	cleanBase := filepath.Clean(base)
	joined := filepath.Join(append([]string{cleanBase}, elems...)...)
	rel, err := filepath.Rel(cleanBase, joined)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errUnsafePath
	}
	return joined, nil
}

// chatPath 返回 CHAT_CONFIG_PATH/<chatId>/<elems...>。
func chatPath(chatId string, elems ...string) (string, error) {
	if err := validateChatId(chatId); err != nil {
		return "", err
	}
	return safeJoin(CHAT_CONFIG_PATH, append([]string{chatId}, elems...)...)
}

// supplierPath 返回 SUPPLIER_CONFIG_PATH/<supplierName>/<elems...>。
func supplierPath(supplierName string, elems ...string) (string, error) {
	if err := validateSupplierName(supplierName); err != nil {
		return "", err
	}
	return safeJoin(SUPPLIER_CONFIG_PATH, append([]string{supplierName}, elems...)...)
}

// supplierTemplatePath 返回 SUPPLIER_TEMPLATE_PATH/<supplierName>/<elems...>。
func supplierTemplatePath(supplierName string, elems ...string) (string, error) {
	if err := validateSupplierName(supplierName); err != nil {
		return "", err
	}
	return safeJoin(SUPPLIER_TEMPLATE_PATH, append([]string{supplierName}, elems...)...)
}

// projectPath 返回 PRODUCT_CONFIG_PATH/<domain>/<elems...>。
func projectPath(domain string, elems ...string) (string, error) {
	if err := validateDomain(domain); err != nil {
		return "", err
	}
	return safeJoin(PRODUCT_CONFIG_PATH, append([]string{domain}, elems...)...)
}

// knowledgeFilePath 返回 PRODUCT_CONFIG_PATH/<domain>/knowledge/<kid>.json。
func knowledgeFilePath(domain string, kid string) (string, error) {
	if err := validateKid(kid); err != nil {
		return "", err
	}
	return projectPath(domain, "knowledge", kid+".json")
}

// writeFileMode 写文件并强制设置权限：os.WriteFile 只在新建文件时设置权限，
// 旧版本以 0777 创建的文件需要 Chmod 才能收紧。
func writeFileMode(name string, data []byte, perm os.FileMode) error {
	if err := os.WriteFile(name, data, perm); err != nil {
		return err
	}
	return os.Chmod(name, perm)
}
