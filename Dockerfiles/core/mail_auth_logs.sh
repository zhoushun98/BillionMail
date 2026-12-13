#!/bin/bash
#
# 让 fail2ban 的 mail-auth jail 一直盯着 postfix / dovecot 的当前日志。
#
# 两个邮件日志每天 0 点轮转：mail.log 被改名，新的 mail.log 要等下一条日志才出现
# （邮件少的机器上可能隔一个多小时）。fail2ban 的 polling 后端发现文件缺失十几秒后
# 就不再监控它，之后文件回来了也不会自己加回去。另外 fail2ban 启动时如果 jail 的日志
# 一个都找不到会直接启动失败。
#
# 所以：日志不存在就先建一个空文件（rsyslog 之后往里追加）；jail 没在盯的日志加回去。
# core.sh 在 fail2ban 启动前用 --files-only 调一次，之后由 cron 每 5 分钟调一次。

LOGS="/opt/billionmail/logs/postfix/mail.log /opt/billionmail/logs/dovecot/mail.log"

for f in ${LOGS}; do
    if [ ! -e "${f}" ]; then
        mkdir -p "$(dirname "${f}")"
        # 与 rsyslog 建的文件权限一致（0640）；用追加方式创建，rsyslog 同时在建也不会截断
        (umask 027 && : >> "${f}")
    fi
done

if [ "$1" = "--files-only" ]; then
    exit 0
fi

# jail 不存在（没启用 fail2ban、或 mail-auth 被停用）时什么都不做
monitored=$(/usr/bin/fail2ban-client get mail-auth logpath 2>/dev/null) || exit 0

for f in ${LOGS}; do
    if ! printf '%s\n' "${monitored}" | grep -qF -- "${f}"; then
        /usr/bin/fail2ban-client set mail-auth addlogpath "${f}" > /dev/null 2>&1 \
            && echo "fail2ban: mail-auth is watching ${f} again"
    fi
done
