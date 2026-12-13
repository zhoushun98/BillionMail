package settings

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"
	"github.com/gogf/gf/os/gtimer"
	"github.com/gogf/gf/v2/os/gfile"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gogf/gf/v2/errors/gerror"

	"billionmail-core/api/settings/v1"
)

func (c *ControllerV1) SetSystemConfig(ctx context.Context, req *v1.SetSystemConfigReq) (res *v1.SetSystemConfigRes, err error) {
	res = &v1.SetSystemConfigRes{}

	// Parameter validation
	if req.AdminUsername != "" {
		if err := validateConfigValue("ADMIN_USERNAME", req.AdminUsername); err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Parameter validation failed: {}", err)))
			return res, nil
		}
	}
	if req.AdminPassword != "" {
		if err := validateConfigValue("ADMIN_PASSWORD", req.AdminPassword); err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Parameter validation failed: {}", err)))
			return res, nil
		}
	}
	if req.SafePath != "" {
		if err := validateConfigValue("SafePath", req.SafePath); err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Parameter validation failed: {}", err)))
			return res, nil
		}
	}
	if req.Hostname != "" {
		if err := validateConfigValue("BILLIONMAIL_HOSTNAME", req.Hostname); err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Parameter validation failed: {}", err)))
			return res, nil
		}
	}

	envMap, err := public.LoadEnvFile()
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to read environment variable file: {}", err)))
		return res, nil
	}

	// 2. Update the configuration items that need to be modified
	modified := updateEnvMap(envMap, req)

	// 3. If there is a modification, write to the file
	if modified {

		if err := saveEnvFile(envMap); err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Failed to update environment variable file: {}", err)))
			return res, nil
		}

		gtimer.AddOnce(500*time.Millisecond, func() {
			err = public.DockerApiFromCtx(ctx).RestartContainerByName(context.Background(), consts.SERVICES.Core)
			if err != nil {
				return
			}
		})

		_ = public.WriteLog(ctx, public.LogParams{
			Type: consts.LOGTYPE.Settings,
			Log:  "Updated system configuration",
			Data: req,
		})

	}
	res.SetSuccess(public.LangCtx(ctx, "Configuration updated successfully"))
	return res, nil
}

// updateEnvMap Update the environment variable map
func updateEnvMap(envMap map[string]string, req *v1.SetSystemConfigReq) bool {
	modified := false

	// Basic configuration
	if req.AdminUsername != "" && req.AdminUsername != envMap["ADMIN_USERNAME"] {
		envMap["ADMIN_USERNAME"] = req.AdminUsername
		modified = true

	}
	if req.AdminPassword != "" && req.AdminPassword != envMap["ADMIN_PASSWORD"] {
		envMap["ADMIN_PASSWORD"] = req.AdminPassword
		modified = true

	}
	if req.SafePath != "" && req.SafePath != envMap["SafePath"] {
		envMap["SafePath"] = req.SafePath
		modified = true

	}
	if req.Hostname != "" && req.Hostname != envMap["BILLIONMAIL_HOSTNAME"] {
		envMap["BILLIONMAIL_HOSTNAME"] = req.Hostname
		modified = true

	}

	return modified
}

// saveEnvFile Save the environment variable to the file
//
// 只改值确实变化的行，其余行（注释、带引号的值）原样保留。任何键或值含回车/换行/空字符
// 都整体拒绝、不动文件——否则一个值就能往 .env 追加任意变量（如 ALLOW_SERVICE_CONFIG_EDIT=1）。
func saveEnvFile(envMap map[string]string) error {
	for k, v := range envMap {
		if k == "" || strings.ContainsAny(k, "\r\n\x00= \t") || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("invalid character in environment variable %q", k)
		}
	}

	content, err := os.ReadFile(envPath)
	if err != nil {
		return err
	}

	lines := strings.Split(string(content), "\n")
	seen := make(map[string]bool, len(envMap))
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val, ok := envMap[key]
		if !ok {
			continue
		}
		seen[key] = true
		if strings.Trim(strings.TrimSpace(parts[1]), `"'`) == val {
			continue
		}
		lines[i] = key + "=" + val
	}

	var extra []string
	for k, v := range envMap {
		if !seen[k] {
			extra = append(extra, k+"="+v)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = append(append(lines[:n-1], extra...), "")
		} else {
			lines = append(lines, extra...)
		}
	}

	return gfile.PutContents(envPath, strings.Join(lines, "\n"))
}
