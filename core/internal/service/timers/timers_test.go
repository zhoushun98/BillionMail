package timers

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gogf/gf/os/gtimer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSafeJobRecoversPanic(t *testing.T) {
	ran := false
	job := safeJob(context.Background(), "test.panic", func() {
		ran = true
		panic("boom")
	})

	assert.NotPanics(t, job)
	assert.True(t, ran)

	var p *struct{ x int }
	assert.NotPanics(t, safeJob(context.Background(), "test.nil_pointer", func() { _ = p.x }))
}

// 真实走一遍 gtimer：任务 panic 后进程不能退出，且任务照常按间隔继续执行
func TestSafeJobKeepsTimerAlive(t *testing.T) {
	var runs int32
	entry := gtimer.Add(100*time.Millisecond, safeJob(context.Background(), "test.gtimer_panic", func() {
		atomic.AddInt32(&runs, 1)
		panic("boom")
	}))
	defer entry.Close()

	require.Eventually(t, func() bool { return atomic.LoadInt32(&runs) >= 2 }, 3*time.Second, 20*time.Millisecond)
}

// gtimer.Exit() 靠 panic 结束任务，safeJob 不能把它吞掉
func TestSafeJobKeepsGtimerExit(t *testing.T) {
	var runs int32
	entry := gtimer.Add(100*time.Millisecond, safeJob(context.Background(), "test.gtimer_exit", func() {
		atomic.AddInt32(&runs, 1)
		gtimer.Exit()
	}))
	defer entry.Close()

	require.Eventually(t, func() bool { return atomic.LoadInt32(&runs) >= 1 }, 3*time.Second, 20*time.Millisecond)
	time.Sleep(500 * time.Millisecond)
	assert.Equal(t, int32(1), atomic.LoadInt32(&runs))
}

// timers.go 里注册的每个 gtimer 任务都必须包一层 safeJob，防止以后新增的任务漏掉
func TestAllTimerJobsWrappedWithSafeJob(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "timers.go", nil, 0)
	require.NoError(t, err)

	registered := 0
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "gtimer" {
			return true
		}

		registered++
		require.NotEmpty(t, call.Args)
		wrapped := false
		if inner, ok := call.Args[len(call.Args)-1].(*ast.CallExpr); ok {
			if fn, ok := inner.Fun.(*ast.Ident); ok && fn.Name == "safeJob" {
				wrapped = true
			}
		}
		assert.True(t, wrapped, "%s: gtimer.%s job must be wrapped with safeJob", fset.Position(call.Pos()), sel.Sel.Name)
		return true
	})

	assert.Greater(t, registered, 20, "expected to find the timer registrations in timers.go")
}
