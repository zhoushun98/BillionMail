package multi_ip_domain

import (
	"context"
	"errors"
	"testing"

	docker "billionmail-core/internal/service/dockerapi"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeHostExecutor 模拟在宿主机上执行命令，记录每次调用
type fakeHostExecutor struct {
	calls  [][]string
	result func(cmd []string) (*docker.HostCommandResult, error)
}

func (f *fakeHostExecutor) ExecHostCommand(_ context.Context, cmd []string) (*docker.HostCommandResult, error) {
	f.calls = append(f.calls, cmd)
	return f.result(cmd)
}

func isListCommand(cmd []string) bool {
	for _, arg := range cmd {
		if arg == "-L" {
			return true
		}
	}
	return false
}

const postroutingListing = `Chain POSTROUTING (policy ACCEPT)
num  target     prot opt source               destination
1    SNAT       all  --  172.66.2.0/24        0.0.0.0/0            /* billionmail-outbound */ to:203.0.113.7
2    MASQUERADE  all  --  172.17.0.0/16        0.0.0.0/0
3    SNAT       all  --  172.66.3.0/24        0.0.0.0/0            /* billionmail-outbound */ to:203.0.113.8
`

func TestDeleteOldRulesSurvivesDeleteError(t *testing.T) {
	f := &fakeHostExecutor{result: func(cmd []string) (*docker.HostCommandResult, error) {
		if isListCommand(cmd) {
			return &docker.HostCommandResult{ExitCode: 0, Output: postroutingListing}, nil
		}
		// ExecHostCommand 出错时返回的 result 是 nil，以前这里会空指针 panic
		return nil, errors.New("docker unavailable")
	}}

	assert.NotPanics(t, func() { _ = deleteOldRules(context.Background(), f) })

	// 只删带 billionmail-outbound 注释的规则，按行号倒序
	require.Len(t, f.calls, 3)
	assert.Equal(t, "3", f.calls[1][len(f.calls[1])-1])
	assert.Equal(t, "1", f.calls[2][len(f.calls[2])-1])
}

func TestDeleteOldRulesReportsListFailure(t *testing.T) {
	f := &fakeHostExecutor{result: func(cmd []string) (*docker.HostCommandResult, error) {
		return &docker.HostCommandResult{ExitCode: 1, Output: "iptables: Permission denied"}, nil
	}}
	assert.Error(t, deleteOldRules(context.Background(), f))

	f = &fakeHostExecutor{result: func(cmd []string) (*docker.HostCommandResult, error) {
		return nil, errors.New("docker unavailable")
	}}
	assert.Error(t, deleteOldRules(context.Background(), f))
}

func TestAddNewRulesSurvivesExecError(t *testing.T) {
	f := &fakeHostExecutor{result: func(cmd []string) (*docker.HostCommandResult, error) {
		return nil, errors.New("docker unavailable")
	}}
	configs := []SubnetIP{{Subnet: "172.66.2.0/24", OutboundIP: "203.0.113.7"}}

	assert.NotPanics(t, func() { _ = addNewRules(context.Background(), f, configs) })
	assert.Len(t, f.calls, 1)
}
