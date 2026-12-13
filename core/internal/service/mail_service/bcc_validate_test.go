package mail_service

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidateBccRule(t *testing.T) {
	ok := [][2]string{
		{"example.com", "audit@example.org"},
		{"@example.com", "audit@example.org"},
		{"user.name+tag@mail.example.co.uk", "audit@example.org"},
	}
	for _, c := range ok {
		assert.NoError(t, ValidateBccRule(c[0], c[1]), "%v", c)
	}

	bad := [][2]string{
		{"example.com\n@victim.com attacker@evil.com", "audit@example.org"},
		{"example.com attacker@evil.com", "audit@example.org"},
		{"user@example.com", "audit@example.org\n@victim.com attacker@evil.com"},
		{"user@example.com", "audit@example.org extra"},
		{"", "audit@example.org"},
		{"user@example.com", ""},
		{"@", "audit@example.org"},
		{"user@", "audit@example.org"},
		{"example", "audit@example.org"},
		{"user@example.com", "example.org"},
	}
	for _, c := range bad {
		assert.Error(t, ValidateBccRule(c[0], c[1]), "%q", c)
	}
}
