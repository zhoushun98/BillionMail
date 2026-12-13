package contact

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUniqueIds(t *testing.T) {
	tests := []struct {
		name string
		in   []int
		want []int
	}{
		{"nil", nil, []int{}},
		{"无重复保持原样", []int{3, 1, 2}, []int{3, 1, 2}},
		{"去重并保持首次出现的顺序", []int{5, 3, 5, 1, 3, 5}, []int{5, 3, 1}},
		{"非正数原样保留交给后续校验", []int{0, 0, -1}, []int{0, -1}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, UniqueIds(tt.in))
		})
	}
}
