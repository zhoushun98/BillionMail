package rbac

import "context"

// isAPIAccessSubject /api 只接受 access token 与 API Token；refresh token（7 天）只能用来换新 token。
func isAPIAccessSubject(c *JWTCustomClaims) bool {
	if c == nil {
		return false
	}
	if c.ApiToken {
		return c.Subject == "api_token"
	}
	return c.Subject == "access_token"
}

// IsConsoleAdminSessionToken 判断会话里保存的 token 是否为 admin 账号的有效 access token。
// 给 /rspamd 这类靠会话 Cookie 鉴权、会注入高权限凭据的入口用：以前只要求“是个能验签的 JWT”，
// refresh token、作废的 API Token、非 admin 账号都能拿到 rspamd 控制器的完整权限。
func IsConsoleAdminSessionToken(ctx context.Context, token string) bool {
	claims, err := JWT().ParseToken(token)
	if err != nil || claims == nil || claims.ApiToken || claims.Subject != "access_token" {
		return false
	}
	roles, err := Account().GetAccountRoles(ctx, claims.AccountId)
	if err != nil {
		return false
	}
	for _, role := range roles {
		if role.RoleName == "admin" {
			return true
		}
	}
	return false
}
