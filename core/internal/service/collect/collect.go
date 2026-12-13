package collect

import (
	"billionmail-core/internal/service/public"
	"context"
	"github.com/gogf/gf/v2/frame/g"
	"os"
	"time"
)

// usageReportEnvKey 打开使用量上报的环境变量，只有值为 "1" 时才上报
const usageReportEnvKey = "BILLIONMAIL_USAGE_REPORT"

// usageReportEnabled 使用量上报默认关闭：以前没有任何开关，每 2 小时把发信量、中继数发给 www.aapanel.com
func usageReportEnabled() bool {
	return os.Getenv(usageReportEnvKey) == "1"
}

func Collect(ctx context.Context) {
	if !usageReportEnabled() {
		return
	}

	g.Log().Debug(ctx, "Collecting mail sent and relay counts")

	apiBase := "https://www.aapanel.com/api/panel/submit_feature_invoked"

	// Get last post time
	var lastPostTime int64
	_ = public.OptionsMgrInstance.GetOption(ctx, "last_post_time", &lastPostTime)

	// Get current time
	curTime := time.Now().Unix()

	if lastPostTime == 0 || curTime-lastPostTime > 24*60*60 {
		// get 0 clock time of today
		// If last post time is not set or more than 24 hours ago, reset to current day start
		lastPostTime = time.Now().Truncate(24 * time.Hour).Unix()
	}

	defer func() {
		// Update last post time
		_ = public.OptionsMgrInstance.SetOption(ctx, "last_post_time", curTime)
	}()

	var cnt int

	// Get sent total count
	cnt, _ = g.DB().Model("mailstat_send_mails").Where("log_time > ?", lastPostTime).Count()

	resp, err := g.Client().ContentJson().Post(ctx, apiBase, g.Map{
		"feature": "bm.sent",
		"cnt":     cnt,
	})

	if err != nil {
		g.Log().Warning(ctx, "Failed to post sent count: ", err)
	}

	g.Log().Debug(ctx, "sent count response: ", string(resp.ReadAll()))

	// Get relay count
	cnt, _ = g.DB().Model("bm_relay").Where("create_time > ?", lastPostTime).Count()

	resp, err = g.Client().ContentJson().Post(ctx, apiBase, g.Map{
		"feature": "bm.relays",
		"cnt":     cnt,
	})

	if err != nil {
		g.Log().Warning(ctx, "Failed to post relay count: ", err)
	}

	g.Log().Debug(ctx, "relay count response: ", string(resp.ReadAll()))
}
