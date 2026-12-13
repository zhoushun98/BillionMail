package timers

import (
	"billionmail-core/internal/service/abnormal_recipient"
	"billionmail-core/internal/service/askai"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/collect"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/fail2ban"
	"billionmail-core/internal/service/log_maintenance"
	"billionmail-core/internal/service/mail_boxes"
	"billionmail-core/internal/service/mail_service"
	"billionmail-core/internal/service/maillog_stat"
	"billionmail-core/internal/service/multi_ip_domain"
	"billionmail-core/internal/service/relay"
	"billionmail-core/internal/service/video_gen"
	"billionmail-core/internal/service/warmup"
	"context"
	"time"

	"github.com/gogf/gf/os/gtimer"
	"github.com/gogf/gf/v2/frame/g"
)

// gtimerExitPanic 是 gtimer.Exit() 用来结束任务的 panic 值（gf v1 没有导出这个常量）
const gtimerExitPanic = "exit"

// safeJob 给定时任务包一层 recover：gf v1 的 gtimer 会把任务里的 panic 重新抛出，直接让 core 进程退出。
// 任何一个任务 panic 都只记录任务名和 panic 内容，不能拖垮整个服务。
func safeJob(ctx context.Context, name string, job func()) func() {
	return func() {
		defer func() {
			if r := recover(); r != nil {
				// gtimer.Exit() 靠 panic 结束任务，要原样抛回给 gtimer 处理
				if s, ok := r.(string); ok && s == gtimerExitPanic {
					panic(r)
				}
				g.Log().Errorf(ctx, "Timer job %s panic: %v", name, r)
			}
		}()

		job()
	}
}

// Start Start initializes and starts all the necessary timers for the service.
func Start(ctx context.Context) (err error) {
	g.Log().Debug(ctx, "Starting timers...")

	// Normalize mailboxes to lowercase
	gtimer.AddOnce(500*time.Millisecond, safeJob(ctx, "mail_boxes.NormalizeMailboxes", func() {
		g.Log().Debug(ctx, "Mailboxes normalization started")

		err = mail_boxes.NormalizeMailboxes()

		if err != nil {
			g.Log().Warning(ctx, "NormalizeMailboxes failed: ", err)
			err = nil // Ignore the error to allow the service to continue
		} else {
			g.Log().Debug(ctx, "Mailboxes normalized successfully")
		}
	}))

	// Start DNS Records checking
	// Ensure the DNS records are fresh on startup
	gtimer.AddOnce(500*time.Millisecond, safeJob(ctx, "domains.RepairDKIMSigningConfig+FreshRecords", func() {
		// repair DKIM signing config
		err = domains.RepairDKIMSigningConfig(ctx)

		if err != nil {
			g.Log().Warning(ctx, "RepairDKIMSigningConfig failed: ", err)
			err = nil
		}

		domains.FreshRecords(ctx)
	}))
	// Check DNS Records every 5 minutes
	gtimer.Add(5*time.Minute, safeJob(ctx, "domains.FreshRecords", func() {
		domains.FreshRecords(ctx)
	}))

	// Start maillog analysis
	gtimer.AddOnce(time.Second, safeJob(ctx, "maillog_stat.MallogEventHandler", func() {
		me := maillog_stat.NewMallogEventHandler("", 1*time.Second)
		me.Start()
	}))

	// Start maillog aggregation
	gtimer.AddOnce(time.Second, safeJob(ctx, "maillog_stat.AggregateMaillogsTask", func() {
		maillog_stat.AggregateMaillogsTask(1 * time.Minute)
	}))

	// Start console panel baseurl update timer
	gtimer.AddOnce(100*time.Millisecond, safeJob(ctx, "domains.UpdateBaseURL", func() {
		domains.UpdateBaseURL(ctx)
	}))
	gtimer.Add(5*time.Minute, safeJob(ctx, "domains.UpdateBaseURL", func() {
		domains.UpdateBaseURL(ctx)
	}))

	g.Log().Debug(ctx, "Start timers complete")

	// Collect mail-sent total and mail-relay total
	gtimer.AddOnce(5*time.Second, safeJob(ctx, "collect.Collect", func() {
		collect.Collect(ctx)
	}))
	gtimer.Add(2*time.Hour, safeJob(ctx, "collect.Collect", func() {
		collect.Collect(ctx)
	}))

	// Fix Postfix main configuration and Rspamd DKIM signing config
	gtimer.AddOnce(5*time.Second, safeJob(ctx, "mail_service.FixConfigs", func() {
		mail_service.FixPostfixMainConfig(ctx)
		mail_service.FixRspamdDKIMSigningConfig(ctx)
		mail_service.FixDovecotSSLConfig(ctx)
	}))

	// ========== Mail task processing: one executor per task ==========
	gtimer.Add(5*time.Second, safeJob(ctx, "batch_mail.ProcessEmailTasks", func() {
		batch_mail.ProcessEmailTasks(ctx)
	}))

	// Idle actuators are cleaned every 10 minutes
	gtimer.Add(10*time.Minute, safeJob(ctx, "batch_mail.CleanupIdleExecutors", func() {
		batch_mail.CleanupIdleExecutors()
		g.Log().Debug(ctx, "Idle task executors cleanup completed")
	}))

	// Test the smtp relay configuration connection status
	gtimer.AddOnce(5*time.Second, safeJob(ctx, "relay.UpdateRelayStatus", func() {
		relay.UpdateRelayStatus(ctx)
	}))

	gtimer.Add(5*time.Minute, safeJob(ctx, "relay.UpdateRelayStatus", func() {
		relay.UpdateRelayStatus(ctx)
	}))
	// 续签证书 首次启动先运行一次
	gtimer.AddOnce(1*time.Second, safeJob(ctx, "domains.AutoRenewSSL", func() {
		domains.AutoRenewSSL(ctx)
	}))

	gtimer.Add(24*time.Hour, safeJob(ctx, "domains.AutoRenewSSL", func() {
		domains.AutoRenewSSL(ctx)
	}))

	gtimer.Add(1*time.Minute, safeJob(ctx, "batch_mail.ProcessApiMailQueueWithLock", func() {
		//gtimer.Add(5*time.Second, func() {
		batch_mail.ProcessApiMailQueueWithLock(ctx)
	}))

	// Sender IP warmup and mail provider warmup
	gtimer.Add(time.Hour, safeJob(ctx, "warmup.PeriodicTask", func() {
		warmup.SenderIpWarmup().PeriodicTask(ctx)
		warmup.SenderIpMailProvider().PeriodicTaskForProviders(ctx)
	}))

	// fail2ban access logs detection
	gtimer.AddOnce(800*time.Millisecond, safeJob(ctx, "fail2ban.AccessLogDetection", fail2ban.NewAccessLogDetection().Start))

	// askai timers
	gtimer.Add(5*time.Second, safeJob(ctx, "askai.AutoGetProjectInfo", askai.AutoGetProjectInfo))

	gtimer.Add(30*time.Minute, safeJob(ctx, "abnormal_recipient.AbnormalRecipientAutoStat", func() {
		abnormal_recipient.AbnormalRecipientAutoStat(context.Background())
	}))

	// Regularly update the success and failure data of marketing tasks
	gtimer.Add(1*time.Minute, safeJob(ctx, "batch_mail.UpdateTaskJoinMailstat", func() {
		batch_mail.UpdateTaskJoinMailstat(ctx)
	}))

	// First sync of SMTP relay configurations to Postfix after refactoring
	gtimer.AddOnce(3*time.Second, safeJob(ctx, "relay.CheckRelayFirstSync", func() {
		relay.CheckRelayFirstSync(ctx)
	}))

	// update iptable
	gtimer.AddOnce(3*time.Second, safeJob(ctx, "multi_ip_domain.ReapplyAllIptablesRules", func() {
		multi_ip_domain.ReapplyAllIptablesRules(ctx)
	}))

	// Updated: Used space in the mailbox
	gtimer.AddOnce(20*time.Second, safeJob(ctx, "mail_boxes.UpdateMailboxesUsedSpace", func() {
		mail_boxes.UpdateMailboxesUsedSpace()
	}))

	gtimer.Add(60*time.Minute, safeJob(ctx, "mail_boxes.UpdateMailboxesUsedSpace", func() {
		mail_boxes.UpdateMailboxesUsedSpace()
	}))

	// Check the email quota and the alert for exceeding the quota
	gtimer.AddOnce(1*time.Minute, safeJob(ctx, "mail_boxes.CheckMailboxesQuotaAlerts", func() {
		mail_boxes.CheckMailboxesQuotaAlerts(ctx)
	}))

	gtimer.Add(60*time.Minute, safeJob(ctx, "mail_boxes.CheckMailboxesQuotaAlerts", func() {
		mail_boxes.CheckMailboxesQuotaAlerts(ctx)
	}))

	// Initialize the quota plugin and update the quota usage status of the domain name and email
	gtimer.AddOnce(1*time.Second, safeJob(ctx, "mail_boxes.InitQuotaPluginAndUpdateUsedSpace", func() {
		err := mail_boxes.InitQuotaPluginAndUpdateUsedSpace(ctx)
		if err != nil {
			g.Log().Warning(ctx, "Initialize the quota plugin and update the quota usage status of the domain name and email,  failed: ", err)
			err = nil
		}
	}))

	// 先同步 core 管理的 postfix 查表配置（凭据跟随 .env），再检查邮件协议加固：
	// 加固要引用其中两个查表，顺序不能反。启动一分钟后执行一次，之后定期复查——
	// 已经到位时只读配置；被改回去的项、上次因为服务还没起来而推迟的项会在复查时补上。
	mailConfigJob := func() {
		relay.EnsurePostfixConfExists(ctx)
		mail_service.EnforceMailHardening(ctx)
	}
	gtimer.AddOnce(1*time.Minute, safeJob(ctx, "mail_service.EnforceMailHardening", mailConfigJob))
	gtimer.Add(10*time.Minute, safeJob(ctx, "mail_service.EnforceMailHardening", mailConfigJob))

	// Video generation pipeline orchestrator
	gtimer.Add(30*time.Second, safeJob(ctx, "video_gen.ProcessVideoJobs", func() {
		video_gen.ProcessVideoJobs(ctx)
	}))

	// Check the domain name blacklist
	gtimer.Add(24*time.Hour, safeJob(ctx, "domains.CheckDomainsBlacklist", func() {
		domains.CheckDomainsBlacklist(ctx)
	}))

	gtimer.Add(24*time.Hour, safeJob(ctx, "log_maintenance.CompressAndCleanupLogs", func() {
		log_maintenance.CompressAndCleanupLogs(ctx)
	}))

	g.Log().Debug(ctx, "All timers started successfully")
	return nil
}
