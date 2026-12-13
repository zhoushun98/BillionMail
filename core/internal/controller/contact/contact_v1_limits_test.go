package contact

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"billionmail-core/api/contact/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMaxImportContactsDefault(t *testing.T) {
	assert.Equal(t, 200000, maxImportContacts)
}

func withImportLimit(t *testing.T, n int) {
	t.Helper()
	orig := maxImportContacts
	maxImportContacts = n
	t.Cleanup(func() { maxImportContacts = orig })
}

func emailLines(n int) []string {
	lines := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lines = append(lines, fmt.Sprintf("user%d@example.com", i))
	}
	return lines
}

func TestParseEmailContent_ImportLimit(t *testing.T) {
	withImportLimit(t, 5)
	ctx := context.Background()

	t.Run("粘贴导入恰好到上限可以", func(t *testing.T) {
		contacts, err := parseEmailContent(ctx, strings.Join(emailLines(5), "\n"), ImportTypePaste)
		require.NoError(t, err)
		assert.Len(t, contacts, 5)
	})

	t.Run("粘贴导入超过上限拒绝", func(t *testing.T) {
		_, err := parseEmailContent(ctx, strings.Join(emailLines(6), "\n"), ImportTypePaste)
		assert.ErrorIs(t, err, errTooManyImportContacts)
	})

	t.Run("空行不计数", func(t *testing.T) {
		content := strings.Join(emailLines(5), "\n\n\n")
		contacts, err := parseEmailContent(ctx, content, ImportTypePaste)
		require.NoError(t, err)
		assert.Len(t, contacts, 5)
	})

	t.Run("CSV 文件导入超过上限拒绝（表头不计数）", func(t *testing.T) {
		ok := "email\n" + strings.Join(emailLines(5), "\n")
		contacts, err := parseEmailContent(ctx, ok, ImportTypeFile)
		require.NoError(t, err)
		assert.Len(t, contacts, 5)

		tooMany := "email\n" + strings.Join(emailLines(6), "\n")
		_, err = parseEmailContent(ctx, tooMany, ImportTypeFile)
		assert.ErrorIs(t, err, errTooManyImportContacts)
	})

	t.Run("无效行也计入上限，避免用大量垃圾行拖慢校验", func(t *testing.T) {
		lines := append(emailLines(2), "x", "y", "z", "w")
		_, err := parseEmailContent(ctx, "email\n"+strings.Join(lines, "\n"), ImportTypeFile)
		assert.ErrorIs(t, err, errTooManyImportContacts)
	})
}

func TestGetSingleGroupTagContactCount_TooManyTags(t *testing.T) {
	tagIds := make([]int, maxTagIdsPerQuery+1)
	for i := range tagIds {
		tagIds[i] = i + 1
	}

	// 超过上限时在拼 SQL 之前就拒绝（不会走到数据库）
	res, err := (&ControllerV1{}).GetSingleGroupTagContactCount(context.Background(), &v1.GetSingleGroupTagContactCountReq{
		GroupId:  1,
		TagIds:   tagIds,
		TagLogic: "AND",
	})

	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.Success)
	assert.Equal(t, 400, res.Code)
	assert.Equal(t, 20, maxTagIdsPerQuery)
}
