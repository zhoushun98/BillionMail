#!/bin/bash

if [ -f "/opt/billionmail/.env" ]; then
    if ! grep -q "ADMIN_USERNAME" /opt/billionmail/.env; then
        ADMIN_USERNAME=$(LC_ALL=C </dev/urandom tr -dc A-Za-z0-9 2> /dev/null | head -c 8)

        # Default administrator account password 
        echo "ADMIN_USERNAME=${ADMIN_USERNAME}" >> /opt/billionmail/.env
    fi

    if ! grep -q "ADMIN_PASSWORD" /opt/billionmail/.env; then
        ADMIN_PASSWORD=$(LC_ALL=C </dev/urandom tr -dc A-Za-z0-9 2> /dev/null | head -c 8)
        # Default administrator account password 
        echo "ADMIN_PASSWORD=${ADMIN_PASSWORD}" >> /opt/billionmail/.env
    fi
fi

# Generate DH params
if [ ! -f "/etc/ssl/mail/dh.pem" ]; then
    cp -d -n /etc/ssl/ssl-self-signed/* /etc/ssl/mail/
fi

# # Generate DH params
# if [ ! -f "/etc/ssl/mail/dh.pem" ]; then
#     openssl dhparam -out /etc/ssl/mail/dh.pem 2048
# fi

# Remove defaults-debian.conf
if [ -f "/etc/fail2ban/jail.d/defaults-debian.conf" ]; then
    rm -f /etc/fail2ban/jail.d/defaults-debian.conf
fi


## Copy fail2ban Filter
# if [ ! -f "/etc/fail2ban/filter.d/core-limit-filter.conf" ]; then
#     cp -f /opt/billionmail/conf/core/fail2ban_init/filter.d/core-limit-filter.conf /etc/fail2ban/filter.d/core-limit-filter.conf
# fi
cp -rf /opt/billionmail/conf/core/fail2ban_init/filter.d/*.conf /etc/fail2ban/filter.d/

## Copy fail2ban Action（action.d 不是挂载目录，每个新容器都要复制一次）
if ls /opt/billionmail/conf/core/fail2ban_init/action.d/*.conf > /dev/null 2>&1; then
    cp -rf /opt/billionmail/conf/core/fail2ban_init/action.d/*.conf /etc/fail2ban/action.d/
fi

## Initialize fail2ban when y, otherwise delete the rule
# Enable fail2ban Access restrictions, specify that the IP exceeds the access limit
if [[ ${FAIL2BAN_INIT} == "y" ]]; then
    ## Copy fail2ban Jail
    cp -rf /opt/billionmail/conf/core/fail2ban_init/jail.d/*-accesslimit.conf /etc/fail2ban/jail.d/

    ## mail-auth jail（邮件登录爆破封禁）
    if [ -f /etc/fail2ban/jail.d/mail-accesslimit.conf ]; then
        # 把占位符换成 Docker 内网网段：Webmail 从这里登录，不能被封
        BM_DOCKER_NET=$(grep -E '^IPV4_NETWORK=' /opt/billionmail/.env 2> /dev/null | tail -n 1 | cut -d= -f2- | tr -d '[:space:]')
        if ! [[ ${BM_DOCKER_NET} =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
            BM_DOCKER_NET="172.66.1"
        fi
        sed -i "s#__BM_DOCKER_NET__#${BM_DOCKER_NET}.0/24#g" /etc/fail2ban/jail.d/mail-accesslimit.conf

        # jail 的日志一个都找不到时 fail2ban 会启动失败，先保证两个邮件日志存在
        bash /mail_auth_logs.sh --files-only

        # fail2ban 起不来的话 supervisord 会连带把整个 core 容器停掉。所以先测一遍配置：
        # 不通过就停用 mail-auth jail，保住管理后台和原有的两个 jail（下次启动会重新尝试）。
        if ! /usr/bin/fail2ban-client -t > /tmp/fail2ban-config-test.log 2>&1; then
            echo "fail2ban: configuration test failed, the mail-auth jail is disabled for this run:"
            cat /tmp/fail2ban-config-test.log
            rm -f /etc/fail2ban/jail.d/mail-accesslimit.conf
        fi
    fi

    if ! grep -q "restart_fail2ban.sh" /var/spool/cron/crontabs/root; then
        chmod +x /restart_fail2ban.sh
        echo "02 0,12 * * * bash /restart_fail2ban.sh" >> /var/spool/cron/crontabs/root
        chmod 600 /var/spool/cron/crontabs/root
        chown root:crontab /var/spool/cron/crontabs/root
        pkill -9 crond
    fi
    # 邮件日志每天轮转，定期把 mail-auth jail 没在盯的日志加回去（见 mail_auth_logs.sh）
    if ! grep -q "mail_auth_logs.sh" /var/spool/cron/crontabs/root; then
        echo "*/5 * * * * bash /mail_auth_logs.sh >> /var/log/fail2ban/mail_auth_logs.log 2>&1" >> /var/spool/cron/crontabs/root
        chmod 600 /var/spool/cron/crontabs/root
    fi
    bash /restart_fail2ban.sh

else
    rm -f /etc/fail2ban/jail.d/*-accesslimit.conf
    echo -e "fail2ban: delete the rule"
fi

if [ ! -d "/opt/billionmail/conf/askai/" ]; then
    mkdir -p /opt/billionmail/conf/askai
fi

if [ ! -d "/opt/billionmail/core/template/" ]; then
    mkdir /opt/billionmail/core/template
fi

if [ ! -d "/opt/billionmail/core/logs/" ]; then
    mkdir /opt/billionmail/core/logs
fi

if [ ! -f "/opt/billionmail/core/logs/access-$(date -u +"%Y%m%d").log" ]; then
    touch /opt/billionmail/core/logs/access-$(date -u +"%Y%m%d").log
fi

cd /opt/billionmail/core/
chmod +x billionmail


exec "$@"