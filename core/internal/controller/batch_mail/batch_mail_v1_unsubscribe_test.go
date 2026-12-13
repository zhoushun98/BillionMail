package batch_mail

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeUnsubscribeGroupIds(t *testing.T) {
	t.Run("dedupes and keeps order", func(t *testing.T) {
		ids, err := normalizeUnsubscribeGroupIds([]int{3, 1, 3, 2, 1})
		require.NoError(t, err)
		assert.Equal(t, []int{3, 1, 2}, ids)
	})

	t.Run("drops non-positive ids", func(t *testing.T) {
		ids, err := normalizeUnsubscribeGroupIds([]int{0, -5, 7})
		require.NoError(t, err)
		assert.Equal(t, []int{7}, ids)
	})

	t.Run("empty is rejected", func(t *testing.T) {
		_, err := normalizeUnsubscribeGroupIds(nil)
		assert.ErrorIs(t, err, errNoUnsubscribeGroups)

		_, err = normalizeUnsubscribeGroupIds([]int{0, -1})
		assert.ErrorIs(t, err, errNoUnsubscribeGroups)
	})

	t.Run("exactly the limit is accepted", func(t *testing.T) {
		in := make([]int, 0, maxUnsubscribeGroups)
		for i := 1; i <= maxUnsubscribeGroups; i++ {
			in = append(in, i)
		}
		ids, err := normalizeUnsubscribeGroupIds(in)
		require.NoError(t, err)
		assert.Len(t, ids, maxUnsubscribeGroups)
	})

	t.Run("over the limit is rejected", func(t *testing.T) {
		in := make([]int, 0, maxUnsubscribeGroups+1)
		for i := 1; i <= maxUnsubscribeGroups+1; i++ {
			in = append(in, i)
		}
		_, err := normalizeUnsubscribeGroupIds(in)
		assert.ErrorIs(t, err, errTooManyUnsubscribeGroups)
	})

	t.Run("a huge request of duplicates collapses", func(t *testing.T) {
		in := make([]int, 1000000)
		for i := range in {
			in[i] = 42
		}
		ids, err := normalizeUnsubscribeGroupIds(in)
		require.NoError(t, err)
		assert.Equal(t, []int{42}, ids)
	})

	t.Run("a huge request of distinct ids is rejected", func(t *testing.T) {
		in := make([]int, 1000000)
		for i := range in {
			in[i] = i + 1
		}
		_, err := normalizeUnsubscribeGroupIds(in)
		assert.ErrorIs(t, err, errTooManyUnsubscribeGroups)
	})
}
