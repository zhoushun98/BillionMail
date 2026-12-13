package collect

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// 只测开关，不调用 Collect：开关失效时 Collect 会真的向外网上报
func TestUsageReportDisabledByDefault(t *testing.T) {
	t.Setenv(usageReportEnvKey, "")
	assert.False(t, usageReportEnabled())

	for _, v := range []string{"0", "true", "yes", "on", " 1", "1 ", "01"} {
		t.Setenv(usageReportEnvKey, v)
		assert.False(t, usageReportEnabled(), "%s=%q should not enable usage report", usageReportEnvKey, v)
	}

	t.Setenv(usageReportEnvKey, "1")
	assert.True(t, usageReportEnabled())
}
