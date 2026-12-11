package multi_ip_domain

import (
	"reflect"
	"testing"
)

func TestSNATAddCommand(t *testing.T) {
	cmd, err := snatAddCommand("172.66.2.0/24", "203.0.113.7")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := []string{
		"chroot", "/host_root", "/sbin/iptables",
		"-t", "nat", "-I", "POSTROUTING",
		"-s", "172.66.2.0/24",
		"-j", "SNAT", "--to-source", "203.0.113.7",
		"-m", "comment", "--comment", snatRuleComment,
	}
	if !reflect.DeepEqual(cmd, want) {
		t.Fatalf("snatAddCommand() = %v, want %v", cmd, want)
	}
}

func TestSNATAddCommandRejectsInjection(t *testing.T) {
	bad := []struct{ subnet, ip string }{
		{"172.66.2.0/24", "1.1.1.1; id; #"},
		{"172.66.2.0/24", "1.1.1.1 -j ACCEPT"},
		{"172.66.2.0/24", "999.1.1.1"},
		{"172.66.2.0/24", ""},
		{"172.66.2.0/24", "::1"},
		{"172.66.2.0/24; id", "1.1.1.1"},
		{"172.66.2.0", "1.1.1.1"},
		{"", "1.1.1.1"},
		{"$(id)", "1.1.1.1"},
	}
	for _, tt := range bad {
		if _, err := snatAddCommand(tt.subnet, tt.ip); err == nil {
			t.Errorf("snatAddCommand(%q, %q) expected error", tt.subnet, tt.ip)
		}
	}
}

func validRecord() map[string]interface{} {
	return map[string]interface{}{
		"domain":           "example.com",
		"outbound_ip":      "203.0.113.7",
		"network_name":     "billionmail-net-20260101120000",
		"subnet":           "172.66.2.0/24",
		"postfix_ip":       "172.66.2.100",
		"aliases":          "aliases-example-com",
		"smtp_server_name": "smtp_bind_ip_203_0_113_7_20260101120000",
	}
}

func TestValidateConfigRecord(t *testing.T) {
	if err := validateConfigRecord(validRecord()); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}

	mutations := map[string]interface{}{
		"domain":           "example.com\nfoo",
		"outbound_ip":      "1.1.1.1; id",
		"network_name":     "net\n    privileged: true",
		"subnet":           "172.66.2.0/24\n",
		"postfix_ip":       "172.66.3.100",
		"aliases":          "a b",
		"smtp_server_name": "smtp unix - n n - - pipe",
	}
	for field, value := range mutations {
		rec := validRecord()
		rec[field] = value
		if err := validateConfigRecord(rec); err == nil {
			t.Errorf("field %s = %q expected error", field, value)
		}
	}
}
