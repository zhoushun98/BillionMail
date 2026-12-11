package rbac

import (
	"billionmail-core/internal/service/public"
	"context"
	"crypto/subtle"
	"strings"
)

// jwtSecretFile 返回持久化 JWT 密钥的位置。core/data 挂载在宿主机 ./core-data，
// 容器重建后密钥不变，已签发的登录态和 API Token 不会全部失效。
var jwtSecretFile = func() string {
	return public.AbsPath("../core/data/jwt_secret")
}

// loadOrCreateJWTSecret 读取或生成独立的随机 JWT 签名密钥。
//
// 不能再用 DBPASS + REDISPASS 拼接当密钥：数据库口令会出现在 Roundcube 配置、
// .env 等多处，一旦泄露就能离线伪造管理员 Token。签名密钥必须独立随机。
func loadOrCreateJWTSecret(file string) (string, error) {
	return public.LoadOrCreateSecretFile(file)
}

// IsCurrentApiToken 判断请求带的 API Token 是否就是当前保存的那一枚。
//
// API Token 永不过期，光验签名不够：一是签名密钥一旦泄露就能伪造任意 ApiToken，
// 二是「重新生成 Token」之后旧 Token 仍然能通过验签。要求与 bm_options 里的
// API_TOKEN 逐字节相等后，伪造的和作废的 Token 都会被拒绝。
func IsCurrentApiToken(ctx context.Context, tokenString string) bool {
	tokenString = strings.TrimSpace(strings.TrimPrefix(tokenString, "Bearer "))
	if tokenString == "" {
		return false
	}

	var stored string
	if err := public.OptionsMgrInstance.GetOption(ctx, "API_TOKEN", &stored); err != nil || stored == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(stored), []byte(tokenString)) == 1
}
