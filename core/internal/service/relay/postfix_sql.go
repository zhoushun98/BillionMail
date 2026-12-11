package relay

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"billionmail-core/internal/service/public"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
)

// postfixSqlConfigContents 生成中继用的两个 postfix pgsql 查表配置。
// 其余 6 个 virtual_* 配置由 postfix 容器启动脚本按 .env 生成，这两个归 core 管。
func postfixSqlConfigContents(dbuser, dbpass, dbname string) map[string]string {
	return map[string]string{
		"pgsql_sender_relay_maps.cf": fmt.Sprintf(`user = %s
password = %s
hosts = pgsql
dbname = %s

query = SELECT CONCAT('[', rc.relay_host, ']:', rc.relay_port) FROM bm_relay_config rc JOIN bm_relay_domain_mapping rdm ON rc.id = rdm.relay_id WHERE rdm.sender_domain = REPLACE('%%s', '@', '') AND rc.active = 1 LIMIT 1`, dbuser, dbpass, dbname),

		"pgsql_sender_transport_maps.cf": fmt.Sprintf(`user = %s
password = %s
hosts = pgsql
dbname = %s

query = SELECT CONCAT(smtp_name, ':') FROM bm_domain_smtp_transport WHERE domain = '%%s' LIMIT 1`, dbuser, dbpass, dbname),
	}
}

// syncPostfixSqlConfigFiles 让 sqlDir 下两个查表配置与给定数据库账号一致：缺失或内容不同就重写。
// 以前只在文件不存在时创建，数据库账号/密码更换后文件里留着旧凭据，postfix 查表认证失败，
// 外部收件人在 RCPT 阶段全部被 451 拒绝。返回 changed 供调用方决定是否 reload postfix。
func syncPostfixSqlConfigFiles(sqlDir, dbuser, dbpass, dbname string) (changed bool, err error) {
	if dbuser == "" || dbpass == "" || dbname == "" {
		// 读不到 .env 时宁可不动，也不能把现有可用的文件改成空账号
		return false, gerror.New("database credentials are incomplete, skip writing postfix SQL configs")
	}

	if err = os.MkdirAll(sqlDir, 0755); err != nil {
		return false, gerror.Newf("Failed to create SQL directory: %v", err)
	}

	for fileName, want := range postfixSqlConfigContents(dbuser, dbpass, dbname) {
		filePath := filepath.Join(sqlDir, fileName)
		if current, readErr := os.ReadFile(filePath); readErr == nil && string(current) == want {
			continue
		}
		if err = os.WriteFile(filePath, []byte(want), 0644); err != nil {
			return changed, gerror.Newf("Failed to write SQL configuration file %s: %v", fileName, err)
		}
		changed = true
		g.Log().Infof(context.Background(), "Wrote SQL configuration file: %s", filePath)
	}

	return changed, nil
}

// createPostfixSqlConfigFile 按 .env 当前的数据库账号同步两个查表配置。
func createPostfixSqlConfigFile() (bool, error) {
	dbpass, _ := public.DockerEnv("DBPASS")
	dbname, _ := public.DockerEnv("DBNAME")
	dbuser, _ := public.DockerEnv("DBUSER")

	return syncPostfixSqlConfigFiles(path.Join(postfixConfigDir, "sql"), dbuser, dbpass, dbname)
}
