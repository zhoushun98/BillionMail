package mail_service

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidatePostfixTimeValue(t *testing.T) {
	valid := []string{"5d", "300s", "4000s", "10s", "1h", "30m", "2w", "0", "600", "99999999s"}
	for _, v := range valid {
		assert.NoError(t, ValidatePostfixTimeValue("queue_run_delay", v), "value %q should be accepted", v)
	}

	invalid := []string{
		"",
		" ",
		"5d\nmailbox_command = /bin/sh -c id",
		"5d\n",
		"5d\r",
		"\n5d",
		"5d 6d",
		" 5d",
		"5d ",
		"5D",
		"5x",
		"d",
		"-5d",
		"5.5d",
		"$maximal_queue_lifetime",
		"123456789s",
		"5ds",
		"5d#",
	}
	for _, v := range invalid {
		assert.Error(t, ValidatePostfixTimeValue("queue_run_delay", v), "value %q should be rejected", v)
	}
}

func TestValidatePostfixQueueID(t *testing.T) {
	// 短 ID（十六进制）和长 ID（enable_long_queue_ids，字母数字）
	valid := []string{"3F1A2B4C5D", "4C2D5E", "ABCDE", "4Kmd6v1Q6Yz2K5J", "4Fxyz12abcdz5ABCDEFG"}
	for _, id := range valid {
		assert.NoError(t, ValidatePostfixQueueID(id), "queue id %q should be accepted", id)
	}

	invalid := []string{
		"",
		"ALL",
		"all",
		"AlL",
		"-d",
		"-ALL",
		"--help",
		"3F1A2B4C5D*",
		"3F1A2B4C5D!",
		"3F1A 2B4C",
		"3F1A2B4C5D\n",
		"../3F1A2B",
		"ABCD",
		"4Fxyz12abcdz5ABCDEFGH",
	}
	for _, id := range invalid {
		assert.Error(t, ValidatePostfixQueueID(id), "queue id %q should be rejected", id)
	}
}
