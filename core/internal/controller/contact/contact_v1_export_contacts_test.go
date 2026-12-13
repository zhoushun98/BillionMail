package contact

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCsvSafeCell(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"user@example.com", "user@example.com"},
		{"=HYPERLINK(\"http://evil\")", "'=HYPERLINK(\"http://evil\")"},
		{"+1+1", "'+1+1"},
		{"-2+3", "'-2+3"},
		{"@SUM(A1)", "'@SUM(A1)"},
		{"\t=1", "'\t=1"},
		{"\r=1", "'\r=1"},
		{"{\"name\":\"=1\"}", "{\"name\":\"=1\"}"},
		{"a=b", "a=b"},
	}

	for _, tt := range tests {
		assert.Equal(t, tt.want, csvSafeCell(tt.in), "input %q", tt.in)
	}
}

func TestExportContactsToCSV_EscapesFormulaCells(t *testing.T) {
	contacts := []*entity.Contact{
		{Email: "=cmd|' /C calc'!A0@evil.com", Active: 1, CreateTime: 1700000000},
		{Email: "normal@example.com", Active: 0, Attribs: map[string]string{"name": "=1+1"}},
	}

	out, err := exportContactsToCSV(contacts)
	require.NoError(t, err)

	records, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 3)

	assert.Equal(t, []string{"email", "attributes", "active", "create_time"}, records[0])
	assert.Equal(t, "'=cmd|' /C calc'!A0@evil.com", records[1][0], "以 = 开头的单元格要加单引号")
	assert.Equal(t, "normal@example.com", records[2][0])
	assert.Equal(t, `{"name":"=1+1"}`, records[2][1], "JSON 以 { 开头，不受影响")
}

func TestZipEntryName(t *testing.T) {
	used := make(map[string]bool)

	tests := []struct {
		name    string
		group   string
		groupId int
		want    string
	}{
		{"普通分组名不变", "VIP 客户", 1, "VIP 客户.csv"},
		{"路径穿越被压平", "../../etc/cron.d/x", 2, ".._.._etc_cron.d_x.csv"},
		{"反斜杠也压平", `..\..\Windows\x`, 3, ".._.._Windows_x.csv"},
		{"绝对路径", "/tmp/x", 4, "_tmp_x.csv"},
		{"只有 .. 时改用分组 id", "..", 5, "group_5.csv"},
		{"空名字改用分组 id", "  ", 6, "group_6.csv"},
		{"控制字符被替换", "a\x00b\nc", 7, "a_b_c.csv"},
		{"压平后重名时带上分组 id", "VIP 客户", 8, "VIP 客户_8.csv"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := zipEntryName(tt.group, tt.groupId, "csv", used)
			assert.Equal(t, tt.want, got)
			assert.NotContains(t, got, "/")
			assert.NotContains(t, got, `\`)
		})
	}
}

func TestCreateZipFileInMemory_EntriesStayInsideArchiveRoot(t *testing.T) {
	used := make(map[string]bool)
	files := []ExportFile{
		{Name: zipEntryName("../../../../root/.ssh/authorized_keys", 1, "txt", used), Content: "a"},
		{Name: zipEntryName("normal", 2, "txt", used), Content: "b"},
	}

	data, err := createZipFileInMemory(files)
	require.NoError(t, err)

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	require.Len(t, zr.File, 2)
	for _, f := range zr.File {
		assert.NotContains(t, f.Name, "/")
		assert.NotContains(t, f.Name, `\`)
		assert.False(t, strings.HasPrefix(f.Name, ".."+"/"))
	}
}
