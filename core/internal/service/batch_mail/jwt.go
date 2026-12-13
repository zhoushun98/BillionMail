package batch_mail

import (
	"billionmail-core/internal/service/public"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/golang-jwt/jwt/v5"
)

// 令牌类型声明（typ）。退订令牌和订阅确认令牌用途不同，解析时核对类型，防止互相冒用。
const (
	TokenTypeUnsubscribe      = "unsubscribe"
	TokenTypeSubscribeConfirm = "subscribe_confirm"
)

// tokenExpiry 两类令牌的有效期
const tokenExpiry = 30 * 24 * time.Hour

// maxTokenLength 本服务签发的令牌远小于这个长度；超长输入直接拒绝，不替未认证请求做解码。
const maxTokenLength = 4096

var (
	errEmptyToken     = errors.New("empty token string")
	errTokenTooLong   = errors.New("token too long")
	errWrongTokenType = errors.New("unexpected token type")
	errMissingEmail   = errors.New("JWT missing email claim")
	errMissingGroup   = errors.New("JWT missing group_token claim")
)

type UnsubscribeClaims struct {
	Email      string `json:"email"`
	TemplateId int    `json:"template_id"`
	TaskId     int    `json:"task_id"`
	GroupId    int    `json:"group_id"`
	Type       string `json:"typ"`
	jwt.RegisteredClaims
}

type SubscribeConfirmClaims struct {
	Email      string `json:"email"`
	GroupToken string `json:"group_token"`
	Type       string `json:"typ"`
	jwt.RegisteredClaims
}

// jwtKey 是一类令牌的签名密钥，首次使用时从 core/data 下的密钥文件读取，不存在就随机生成。
//
// 以前的密钥是固定字符串加 config.yaml 里公开的 server.address、sessionIdName、serverAgent
// 做 SHA256（bm_options 里存的也是它），任何人都能离线算出来伪造令牌；两类令牌还共用
// 同一个 once/config，谁先调用谁决定两类令牌的密钥。现在每类令牌一个随机密钥文件、
// 一个独立的 sync.Once，也不再读取 bm_options 里的旧值。
type jwtKey struct {
	name string
	file func() string
	once sync.Once
	key  []byte
}

func newJWTKey(name string, file func() string) *jwtKey {
	return &jwtKey{name: name, file: file}
}

func (k *jwtKey) get() []byte {
	k.once.Do(func() {
		secret, err := public.LoadOrCreateSecretFile(k.file())
		if err != nil {
			// 落盘失败时退回进程内随机密钥：本次进程签发的令牌可用，至少不会变成可伪造
			g.Log().Errorf(context.Background(), "load %s jwt secret failed, using ephemeral key: %v", k.name, err)
			buf := make([]byte, 32)
			_, _ = rand.Read(buf)
			k.key = buf
			return
		}
		k.key = []byte(secret)
	})

	return k.key
}

// 密钥文件放在 core/data（宿主机 ./core-data）下，容器重建后不变，已发出的链接继续有效。
var (
	unsubscribeJWTKey = newJWTKey(TokenTypeUnsubscribe, func() string {
		return public.AbsPath("../core/data/unsubscribe_jwt_secret")
	})
	subscribeConfirmJWTKey = newJWTKey(TokenTypeSubscribeConfirm, func() string {
		return public.AbsPath("../core/data/subscribe_confirm_jwt_secret")
	})
)

func newRegisteredClaims() jwt.RegisteredClaims {
	now := time.Now()

	return jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(now.Add(tokenExpiry)),
		IssuedAt:  jwt.NewNumericDate(now),
	}
}

func signJWT(k *jwtKey, claims jwt.Claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(k.get())
}

// parseJWT 只接受 HS256 签名、带 exp 且未过期的令牌，结果写入 claims。
func parseJWT(k *jwtKey, tokenString string, claims jwt.Claims) error {
	if tokenString == "" {
		return errEmptyToken
	}

	if len(tokenString) > maxTokenLength {
		return errTokenTooLong
	}

	_, err := jwt.ParseWithClaims(tokenString, claims,
		func(*jwt.Token) (interface{}, error) {
			return k.get(), nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return fmt.Errorf("failed to parse JWT: %w", err)
	}

	return nil
}

// GenerateUnsubscribeJWT generate unsubscribe JWT
func GenerateUnsubscribeJWT(email string, templateId, taskId, groupId int) (string, error) {
	return signJWT(unsubscribeJWTKey, UnsubscribeClaims{
		Email:            email,
		TemplateId:       templateId,
		TaskId:           taskId,
		GroupId:          groupId,
		Type:             TokenTypeUnsubscribe,
		RegisteredClaims: newRegisteredClaims(),
	})
}

// ParseUnsubscribeJWT 解析退订JWT
func ParseUnsubscribeJWT(tokenString string) (*UnsubscribeClaims, error) {
	claims := &UnsubscribeClaims{}
	if err := parseJWT(unsubscribeJWTKey, tokenString, claims); err != nil {
		return nil, err
	}

	if claims.Type != TokenTypeUnsubscribe {
		return nil, errWrongTokenType
	}

	if claims.Email == "" {
		return nil, errMissingEmail
	}

	return claims, nil
}

func GenerateSubscribeConfirmJWT(email, groupToken string) (string, error) {
	return signJWT(subscribeConfirmJWTKey, SubscribeConfirmClaims{
		Email:            email,
		GroupToken:       groupToken,
		Type:             TokenTypeSubscribeConfirm,
		RegisteredClaims: newRegisteredClaims(),
	})
}

func ParseSubscribeConfirmJWT(tokenString string) (*SubscribeConfirmClaims, error) {
	claims := &SubscribeConfirmClaims{}
	if err := parseJWT(subscribeConfirmJWTKey, tokenString, claims); err != nil {
		return nil, err
	}

	if claims.Type != TokenTypeSubscribeConfirm {
		return nil, errWrongTokenType
	}

	if claims.Email == "" {
		return nil, errMissingEmail
	}

	if claims.GroupToken == "" {
		return nil, errMissingGroup
	}

	return claims, nil
}
