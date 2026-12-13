package rbac

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func TestIsAPIAccessSubject(t *testing.T) {
	mk := func(subject string, apiToken bool) *JWTCustomClaims {
		return &JWTCustomClaims{ApiToken: apiToken, RegisteredClaims: jwt.RegisteredClaims{Subject: subject}}
	}
	assert.True(t, isAPIAccessSubject(mk("access_token", false)))
	assert.True(t, isAPIAccessSubject(mk("api_token", true)))

	assert.False(t, isAPIAccessSubject(mk("refresh_token", false)), "refresh token 不能直接调接口")
	assert.False(t, isAPIAccessSubject(mk("refresh_token", true)))
	assert.False(t, isAPIAccessSubject(mk("access_token", true)))
	assert.False(t, isAPIAccessSubject(mk("", false)))
	assert.False(t, isAPIAccessSubject(nil))
}
