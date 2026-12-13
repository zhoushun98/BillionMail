package subscribe_list

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// 公开订阅接口（/api/subscribe/submit）未认证即可调用，只要知道表单里的分组 token。
// 以前 email、attribs 都不做校验：任意字符串当收件人写进联系人表，attribs 不限键数和长度
// 原样写进 JSONB，还能写入系统内部使用的键。
const (
	// maxSubscribeEmailLen、maxEmailLocalPartLen 是 RFC 5321 对地址总长和本地部分的上限
	maxSubscribeEmailLen = 254
	maxEmailLocalPartLen = 64

	maxSubscribeAttribs        = 50
	maxSubscribeAttribValueLen = 1000
)

var (
	// 本地部分：RFC 5322 dot-atom（与浏览器 input type=email 一致），不接受引号、空白、尖括号、控制字符
	emailLocalPartPattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")

	// 域名：至少两段，每段 1-63 个字母数字或连字符且首尾不是连字符，顶级域以字母开头、至少 2 个字符
	emailDomainPattern = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,61}[A-Za-z0-9]$`)

	attribKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
)

// reservedAttribKeys 是系统内部写入联系人 attribs 的键（视频外联、线索评分）。
// 它们会被拼进后台「视频外联」列表的链接和营销邮件，公开表单能写入就构成存储型 XSS。
var reservedAttribKeys = map[string]struct{}{
	"video_url":        {},
	"thumbnail_url":    {},
	"landing_page_url": {},
	"lead_tier":        {},
	"lead_score":       {},
	"lead_signals":     {},
}

var (
	errInvalidEmail       = errors.New("invalid email address")
	errTooManyAttribs     = fmt.Errorf("too many attributes, at most %d", maxSubscribeAttribs)
	errInvalidAttribKey   = errors.New("attribute names may only contain letters, digits and underscores (1-64 characters)")
	errAttribValueTooLong = fmt.Errorf("attribute values may be at most %d characters", maxSubscribeAttribValueLen)
)

// normalizeSubscribeEmail 去掉首尾空白，校验邮箱格式和长度后返回。只做校验，不改大小写。
func normalizeSubscribeEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	if email == "" || len(email) > maxSubscribeEmailLen {
		return "", errInvalidEmail
	}

	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at > maxEmailLocalPartLen {
		return "", errInvalidEmail
	}

	if !emailLocalPartPattern.MatchString(email[:at]) || !emailDomainPattern.MatchString(email[at+1:]) {
		return "", errInvalidEmail
	}

	return email, nil
}

// validateSubscribeAttribs 校验公开表单提交的自定义属性：最多 50 个键，键名只允许字母数字下划线，
// 值最多 1000 个字符，不允许写系统内部键（不区分大小写）。
func validateSubscribeAttribs(attribs map[string]string) error {
	if len(attribs) > maxSubscribeAttribs {
		return errTooManyAttribs
	}

	for key, value := range attribs {
		if !attribKeyPattern.MatchString(key) {
			return errInvalidAttribKey
		}

		if _, reserved := reservedAttribKeys[strings.ToLower(key)]; reserved {
			// key 已通过上面的字符集校验，可以原样回显
			return fmt.Errorf("attribute %q is reserved", key)
		}

		if utf8.RuneCountInString(value) > maxSubscribeAttribValueLen {
			return errAttribValueTooLong
		}
	}

	return nil
}
