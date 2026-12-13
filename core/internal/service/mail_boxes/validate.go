package mail_boxes

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	v1 "billionmail-core/api/mail_boxes/v1"
	"billionmail-core/internal/service/public"
)

// localPartPattern 邮箱名：字母数字开头结尾，中间允许 . _ + -；接口层原来的 regex:[\w-]{1,} 没有锚定，
// 只要含一个单词字符就通过，../../conf/dovecot/conf.d 这类值会让 maildir 落到 vmail 目录之外
var localPartPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?$`)

var mailDomainPattern = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))+$`)

// validateMailboxIdentity 校验 local_part、domain、username 三者格式一致（调用前应已转小写）
func validateMailboxIdentity(m *v1.Mailbox) error {
	if !localPartPattern.MatchString(m.LocalPart) || strings.Contains(m.LocalPart, "..") {
		return fmt.Errorf("invalid mailbox name: %q", m.LocalPart)
	}
	if len(m.Domain) > 253 || !mailDomainPattern.MatchString(m.Domain) {
		return fmt.Errorf("invalid mailbox domain: %q", m.Domain)
	}
	if m.Username != m.LocalPart+"@"+m.Domain {
		return fmt.Errorf("username %q does not match %s@%s", m.Username, m.LocalPart, m.Domain)
	}
	return nil
}

// safeMaildirRoot 返回 vmail-data/<domain>/<local_part>，并确认结果仍在 vmailRoot 之下
func safeMaildirRoot(vmailRoot, domain, localPart string) (string, error) {
	root := filepath.Join(vmailRoot, domain, localPart)
	rel, err := filepath.Rel(vmailRoot, root)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || strings.Count(rel, string(filepath.Separator)) != 1 {
		return "", fmt.Errorf("maildir path escapes vmail root: domain=%q local_part=%q", domain, localPart)
	}
	return root, nil
}

func vmailRootPath() string {
	return public.AbsPath("../vmail-data")
}
