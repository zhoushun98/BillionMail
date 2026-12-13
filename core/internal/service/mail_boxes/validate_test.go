package mail_boxes

import (
	"path/filepath"
	"testing"

	v1 "billionmail-core/api/mail_boxes/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateMailboxIdentity(t *testing.T) {
	ok := []v1.Mailbox{
		{LocalPart: "abuse", Domain: "xnexa.vip", Username: "abuse@xnexa.vip"},
		{LocalPart: "first.last+tag", Domain: "mail.example.co.uk", Username: "first.last+tag@mail.example.co.uk"},
		{LocalPart: "a", Domain: "b.cn", Username: "a@b.cn"},
	}
	for _, m := range ok {
		m := m
		assert.NoError(t, validateMailboxIdentity(&m), m.Username)
	}

	bad := []v1.Mailbox{
		{LocalPart: "../../conf/dovecot/conf.d", Domain: "example.com", Username: "../../conf/dovecot/conf.d@example.com"},
		{LocalPart: "a..b", Domain: "example.com", Username: "a..b@example.com"},
		{LocalPart: ".abc", Domain: "example.com", Username: ".abc@example.com"},
		{LocalPart: "abc", Domain: "../etc", Username: "abc@../etc"},
		{LocalPart: "abc", Domain: "example.com/x", Username: "abc@example.com/x"},
		{LocalPart: "vvveeew1@supser.de", Domain: "supser.de", Username: "vvveeew1@supser.de@supser.de"},
		{LocalPart: "abc", Domain: "example.com", Username: "other@example.com"},
		{LocalPart: "", Domain: "example.com", Username: "@example.com"},
	}
	for _, m := range bad {
		m := m
		assert.Error(t, validateMailboxIdentity(&m), m.Username)
	}
}

func TestSafeMaildirRoot(t *testing.T) {
	base := filepath.Join(t.TempDir(), "vmail-data")

	root, err := safeMaildirRoot(base, "example.com", "abuse")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(base, "example.com", "abuse"), root)

	for _, c := range [][2]string{
		{"example.com", "../../conf"},
		{"..", "x"},
		{"example.com", ""},
		{"example.com", "a/b"},
		{"", "abuse"},
	} {
		_, err := safeMaildirRoot(base, c[0], c[1])
		assert.Error(t, err, "domain=%q local=%q", c[0], c[1])
	}
}
