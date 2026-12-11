package maillog_stat

import (
	"billionmail-core/internal/service/public"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"net/url"
	"strings"
	"sync"

	"github.com/gogf/gf/v2/frame/g"
)

// 跟踪链接 = Encrypt 密文 + "." + HMAC 签名。
//
// Encrypt 把 AES 密钥和 IV 直接夹在密文里，只起混淆作用，任何人都能构造合法密文，
// 进而伪造打开/点击记录、把 /pmta 当开放重定向。签名密钥只存在服务端，
// 没有它就造不出能通过校验的链接。
const trackingSigSep = "."

// trackingSigLen 是截断后的 HMAC 字节数（128 bit）。
const trackingSigLen = 16

var errBadTrackingSignature = errors.New("invalid tracking signature")

var (
	trackingKeyOnce sync.Once
	trackingKey     []byte
)

// trackingSecretFile 放在 core/data 下，与 JWT 密钥一样随容器重建保留。
var trackingSecretFile = func() string {
	return public.AbsPath("../core/data/tracking_secret")
}

func trackingSecret() []byte {
	trackingKeyOnce.Do(func() {
		secret, err := public.LoadOrCreateSecretFile(trackingSecretFile())
		if err != nil {
			// 落盘失败时退回进程内随机密钥：链接在本次进程内有效，至少不会变成可伪造
			g.Log().Error(context.Background(), "load tracking secret failed, using ephemeral key:", err)
			buf := make([]byte, 32)
			_, _ = rand.Read(buf)
			trackingKey = buf
			return
		}
		trackingKey = []byte(secret)
	})

	return trackingKey
}

func trackingSignature(token string) string {
	mac := hmac.New(sha256.New, trackingSecret())
	mac.Write([]byte(token))

	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:trackingSigLen])
}

// SignTrackingToken 生成带签名的跟踪令牌，用于 /pmta/<token>。
func SignTrackingToken(data interface{}) string {
	token := Encrypt(data)

	return token + trackingSigSep + trackingSignature(token)
}

// ParseTrackingToken 校验并解出跟踪令牌。
//
// 返回 signed=true 表示签名有效；不带签名的旧链接（升级前已发出的邮件）仍能解出内容，
// 但 signed=false，调用方不得据此记录统计或自动跳转。带了签名但校验失败直接报错。
func ParseTrackingToken(s string, result interface{}) (signed bool, err error) {
	token, sig, hasSig := strings.Cut(s, trackingSigSep)
	if !hasSig {
		return false, Decrypt(token, result)
	}

	if !hmac.Equal([]byte(sig), []byte(trackingSignature(token))) {
		return false, errBadTrackingSignature
	}

	return true, Decrypt(token, result)
}

// isSafeRedirectURL 只允许跳转到绝对的 http/https 地址。
func isSafeRedirectURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}

	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// legacyClickPage 给旧版无签名点击链接用：不自动跳转，展示目标地址由收件人自己决定是否继续，
// 这样旧邮件里的链接还能用，但 /pmta 不能再被拿来做开放重定向。
func legacyClickPage(target string) string {
	esc := html.EscapeString(target)

	return `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>Redirect</title></head>` +
		`<body style="font-family:sans-serif;max-width:640px;margin:48px auto;padding:0 16px">` +
		`<p>You are leaving this message to visit:</p>` +
		`<p style="word-break:break-all"><a rel="noopener noreferrer" href="` + esc + `">` + esc + `</a></p>` +
		`</body></html>`
}
