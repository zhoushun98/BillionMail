package public

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/os/gfile"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const snapshotBase = "../logs/core/operation_log"

func writeSnapshotFile(logType string, userID int64, data interface{}) (string, error) {
	dateDir := time.Now().Format("2006-01-02")
	dir := filepath.Join(AbsPath(snapshotBase), dateDir)
	if err := gfile.Mkdir(dir); err != nil {
		return "", err
	}
	ts := time.Now().Format("20060102_150405")
	filename := fmt.Sprintf("%s_%d_%s_%s.json", logType, userID, ts, RandomStr(5))
	path := filepath.Join(dir, filename)
	content, _ := json.MarshalIndent(redactSnapshot(data), "", "  ")
	if err := os.WriteFile(path, content, 0600); err != nil {
		return "", err
	}
	return path, nil
}

// sensitiveKeyParts：键名（小写、去掉 _ 和 -）包含这些片段的字段在快照里打码。
// 调用方习惯直接传整个请求结构体（Data: req），里面有 Authorization 头、口令、私钥等。
var sensitiveKeyParts = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie",
	"privatekey", "keypem", "keydata", "apikey", "passencode", "safepath",
}

// sensitiveExactKeys：单独出现时就是私钥/口令的短键名
var sensitiveExactKeys = map[string]bool{"key": true, "pass": true, "pwd": true, "dbpass": true, "redispass": true}

func isSensitiveKey(k string) bool {
	norm := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(k))
	if sensitiveExactKeys[norm] {
		return true
	}
	for _, p := range sensitiveKeyParts {
		if strings.Contains(norm, p) {
			return true
		}
	}
	return false
}

// redactSnapshot 把任意数据转成 JSON 树后对敏感键打码，返回可直接序列化的副本。
func redactSnapshot(data interface{}) interface{} {
	raw, err := json.Marshal(data)
	if err != nil {
		return "[unserializable]"
	}
	var tree interface{}
	if err = json.Unmarshal(raw, &tree); err != nil {
		return "[unserializable]"
	}
	return redactNode(tree)
}

func redactNode(n interface{}) interface{} {
	switch v := n.(type) {
	case map[string]interface{}:
		for k, child := range v {
			if isSensitiveKey(k) {
				if child != nil && child != "" {
					v[k] = "***"
				}
				continue
			}
			v[k] = redactNode(child)
		}
		return v
	case []interface{}:
		for i := range v {
			v[i] = redactNode(v[i])
		}
		return v
	default:
		return v
	}
}

type LogParams struct {
	UserID int64
	Type   string
	Log    string
	IP     string
	Data   interface{}
}

func GetCurrentAccountId(ctx context.Context) int64 {
	value := ctx.Value("accountId")
	if value == nil {
		return 0
	}
	accountId, ok := value.(int64)
	if !ok {
		return 0
	}
	return accountId
}

func WriteLog(ctx context.Context, params LogParams) error {

	userId := GetCurrentAccountId(ctx)
	req := ghttp.RequestFromCtx(ctx)
	ip := ""
	if req != nil {
		ip = req.GetClientIp()
	}
	filePath := ""
	if params.Data != nil && params.Data != "" {
		filePath, _ = writeSnapshotFile(params.Type, int64(userId), params.Data)
	}

	_, err := g.DB().Model("bm_operation_logs").Data(g.Map{
		"user_id": userId,
		"type":    params.Type,
		"log":     params.Log,
		"ip":      ip,
		"info":    filePath,
		"addtime": time.Now().Unix(),
	}).InsertIgnore()
	return err
}
