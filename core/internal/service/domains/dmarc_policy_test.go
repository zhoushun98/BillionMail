package domains

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDmarcPolicyEnforced(t *testing.T) {
	yes := []string{
		"v=DMARC1; p=quarantine; rua=mailto:a@b.com",
		"v=DMARC1;p=reject",
		"v=dmarc1; P = Reject ; pct=100",
	}
	no := []string{
		"v=DMARC1; p=none; rua=mailto:a@b.com",
		"v=DMARC1; sp=reject; p=none",
		"v=DMARC1",
		"v=DMARC1; p=quarantined",
	}
	for _, s := range yes {
		assert.True(t, dmarcPolicyEnforced(s), s)
	}
	for _, s := range no {
		assert.False(t, dmarcPolicyEnforced(s), s)
	}
}
