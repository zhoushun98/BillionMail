package mail_services

import (
	docker "billionmail-core/internal/service/dockerapi"
	"billionmail-core/internal/service/public"
	"context"
	"strings"

	"github.com/gogf/gf/v2/encoding/gjson"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/mail_services/v1"
	"billionmail-core/internal/consts"
)

func (c *ControllerV1) GetPostfixQueueList(ctx context.Context, req *v1.GetPostfixQueueListReq) (res *v1.GetPostfixQueueListRes, err error) {
	res = &v1.GetPostfixQueueListRes{}
	dk, dockerErr := docker.NewDockerAPI()
	if dockerErr != nil {
		g.Log().Error(ctx, "Failed to connect to Docker API:", dockerErr)
		res.SetError(gerror.New(public.LangCtx(ctx, "docker api unavailable: {}", dockerErr.Error())))
		return res, nil
	}
	defer dk.Close()
	// 不能把 domain 拼进 sh -c：它是请求参数，拼进去就是容器内 root 命令注入。
	// 固定执行 postqueue -j，按域名过滤放到 Go 里做。
	cmd := []string{"postqueue", "-j"}
	result, err := dk.ExecCommandByName(ctx, consts.SERVICES.Postfix, cmd, "root")
	if err != nil {
		g.Log().Error(ctx, "Failed to execute command in container :", err, "command:", strings.Join(cmd, " "))
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to execute command in container: {}", err.Error())))
		return res, nil
	}

	if result == nil {
		g.Log().Error(ctx, "The result of the command is empty:", "command:", strings.Join(cmd, " "))
		res.SetError(gerror.New(public.LangCtx(ctx, "The result of the command is empty: {}", strings.Join(cmd, " "))))
		return res, nil
	}
	if result.ExitCode != 0 {
		g.Log().Error(ctx, "The command execution returns a nonzero status:", result.ExitCode, "output:", result.Output, "command:", strings.Join(cmd, " "))
		res.SetError(gerror.New(public.LangCtx(ctx, "Command execution failed, exit code: {}, output: {}", result.ExitCode, result.Output)))
		return res, nil
	}

	lines := strings.Split(result.Output, "\n")
	list := make([]v1.QueueMailItem, 0)
	for _, line := range lines {
		if strings.TrimSpace(line) == "" || !queueLineMatches(line, req.Domain) {
			continue
		}
		var item struct {
			QueueName    string `json:"queue_name"`
			QueueID      string `json:"queue_id"`
			ArrivalTime  int64  `json:"arrival_time"`
			MessageSize  int    `json:"message_size"`
			ForcedExpire bool   `json:"forced_expire"`
			Sender       string `json:"sender"`
			Recipients   []struct {
				Address     string `json:"address"`
				DelayReason string `json:"delay_reason,omitempty"`
			} `json:"recipients"`
		}
		if err := gjson.Unmarshal([]byte(line), &item); err != nil {
			continue
		}
		if item.QueueName != "deferred" {
			continue
		}
		for _, r := range item.Recipients {
			list = append(list, v1.QueueMailItem{
				QueueID:      item.QueueID,
				Sender:       item.Sender,
				Recipients:   nil,
				ArrivalTime:  item.ArrivalTime,
				DelayReason:  r.DelayReason,
				MessageSize:  item.MessageSize,
				QueueName:    item.QueueName,
				ForcedExpire: item.ForcedExpire,
				Recipient:    r.Address,
			})
		}
	}
	res.Data.List = list
	res.Data.Total = len(list)
	res.SetSuccess(public.LangCtx(ctx, "get postfix queue list success"))
	return res, nil
}

// queueLineMatches 取代原来的 `grep -i '<domain>'`：对 postqueue -j 的单行 JSON
// 做大小写不敏感的子串匹配，domain 为空时全部保留。
func queueLineMatches(line, domain string) bool {
	if domain == "" {
		return true
	}

	return strings.Contains(strings.ToLower(line), strings.ToLower(domain))
}
