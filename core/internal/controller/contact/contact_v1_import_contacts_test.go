package contact

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCSVContent_ShortRowsAreSkipped(t *testing.T) {
	// email 在第 2 列，中间夹着列数不足的行：原先 record[1] 越界直接 panic
	content := "name,email,active\nAlice\nBob,bob@example.com,0\n,\nCarol,carol@example.com\n"

	var emails []string
	require.NotPanics(t, func() {
		contacts, err := parseCSVContent(context.Background(), content)
		require.NoError(t, err)
		for _, c := range contacts {
			emails = append(emails, c.Email)
		}
	})

	assert.Equal(t, []string{"bob@example.com", "carol@example.com"}, emails)
}
