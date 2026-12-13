#!/usr/bin/env bash
#
# 数据库权限加固：应用改用非超级用户账号，本地连接一律要求密码。
#
# 背景：官方部署里 .env 的 DBUSER（默认 billionmail）是 PostgreSQL 的初始超级用户，
# postfix / dovecot / roundcube / core 都直接用它连库；pg_hba 对本地 socket 和回环地址
# 又是 trust（免密），而 socket 目录还挂进了 postfix、dovecot 容器。任何一个容器被拿下，
# 都能免密以超级用户执行 COPY ... TO PROGRAM，直接在数据库容器里跑命令。
# PostgreSQL 16+ 不允许去掉初始超级用户的 SUPERUSER，所以只能换账号。
#
# 本脚本（可重复执行）：
#   1. 新建非超级用户 billionmail_app，把库、public schema 及其中所有对象的属主转给它；
#   2. 原超级用户改成随机密码，只写入 /root/.billionmail-pgsql-superuser（0600），供运维使用；
#   3. .env 的 DBUSER / DBPASS 改为新账号（原文件备份为 .env.bak-<时间>）；
#   4. pg_hba 中 local / 127.0.0.1 / ::1 的 trust 改为 scram-sha-256 并重载；
#   5. postfix 中继查表配置（pgsql_sender_*_maps.cf）同步为新账号；
#   6. 重建 core、postfix、dovecot、rspamd、webmail，让它们用新账号连库，并验证 postfix 查表正常。
#
# 用法：在 BillionMail 部署目录下执行  ./harden-pgsql.sh
#
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
[ -f docker-compose.yml ] && [ -f .env ] || { echo "错误：请在 BillionMail 部署目录下执行" >&2; exit 1; }

APP_ROLE=billionmail_app
SUPER_FILE=/root/.billionmail-pgsql-superuser
TS=$(date +%Y%m%d-%H%M%S)

env_get() { grep -E "^$1=" .env | tail -1 | cut -d= -f2-; }
gen_pw() { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }

DBNAME=$(env_get DBNAME)
DBUSER=$(env_get DBUSER)
PG=$(docker compose ps -q pgsql-billionmail)
[ -n "$PG" ] || { echo "错误：pgsql 容器未运行" >&2; exit 1; }

# 已是加固后的状态：只确保 pg_hba，不重复改账号
if [ "$DBUSER" = "$APP_ROLE" ]; then
    echo "==> .env 已在使用 $APP_ROLE，跳过账号迁移"
    SUPER_USER=$(grep -E '^user=' "$SUPER_FILE" | cut -d= -f2-)
    SUPER_PW=$(grep -E '^password=' "$SUPER_FILE" | cut -d= -f2-)
else
    SUPER_USER=$DBUSER
    SUPER_PW=$(gen_pw)
    APP_PW=$(gen_pw)

    is_super=$(docker exec "$PG" psql -U "$SUPER_USER" -d "$DBNAME" -At -c "select rolsuper from pg_roles where rolname = current_user" </dev/null)
    [ "$is_super" = "t" ] || { echo "错误：$SUPER_USER 不是超级用户，环境与预期不符，停止" >&2; exit 1; }

    echo "==> 创建 / 更新 $APP_ROLE"
    docker exec -i "$PG" psql -v ON_ERROR_STOP=1 -U "$SUPER_USER" -d "$DBNAME" -At <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '$APP_ROLE') THEN
    CREATE ROLE $APP_ROLE LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END \$\$;
ALTER ROLE $APP_ROLE LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '$APP_PW';
SQL

    echo "==> 转移对象属主"
    docker exec -i "$PG" psql -v ON_ERROR_STOP=1 -U "$SUPER_USER" -d "$DBNAME" -At <<SQL
DO \$\$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT c.relname, c.relkind
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','f','S')
       AND NOT (c.relkind = 'S' AND EXISTS (
             SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype IN ('a','i')))
  LOOP
    EXECUTE format('ALTER %s public.%I OWNER TO $APP_ROLE',
      CASE r.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW'
                     WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'f' THEN 'FOREIGN TABLE' ELSE 'TABLE' END,
      r.relname);
  END LOOP;

  FOR r IN
    SELECT t.typname, t.typtype
      FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE n.nspname = 'public' AND t.typtype IN ('e','d')
  LOOP
    EXECUTE format('ALTER %s public.%I OWNER TO $APP_ROLE',
      CASE r.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, r.typname);
  END LOOP;

  FOR r IN
    SELECT p.oid::regprocedure AS sig
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'public'
  LOOP
    EXECUTE format('ALTER ROUTINE %s OWNER TO $APP_ROLE', r.sig);
  END LOOP;
END \$\$;
ALTER SCHEMA public OWNER TO $APP_ROLE;
ALTER DATABASE "$DBNAME" OWNER TO $APP_ROLE;
SQL

    left=$(docker exec "$PG" psql -U "$SUPER_USER" -d "$DBNAME" -At -c \
        "select count(*) from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relowner <> (select oid from pg_roles where rolname='$APP_ROLE') and c.relkind in ('r','p','v','m','f')" </dev/null)
    [ "$left" = "0" ] || { echo "错误：仍有 $left 个对象未转移属主，停止" >&2; exit 1; }

    echo "==> 原超级用户改为随机密码，写入 $SUPER_FILE"
    umask 077
    printf 'user=%s\npassword=%s\n' "$SUPER_USER" "$SUPER_PW" > "$SUPER_FILE.tmp"
    docker exec "$PG" psql -v ON_ERROR_STOP=1 -U "$SUPER_USER" -d "$DBNAME" -At -c "ALTER ROLE \"$SUPER_USER\" PASSWORD '$SUPER_PW'" </dev/null
    mv "$SUPER_FILE.tmp" "$SUPER_FILE"
    chmod 600 "$SUPER_FILE"

    echo "==> 更新 .env（备份 .env.bak-$TS）"
    cp -a .env ".env.bak-$TS"
    chmod 600 ".env.bak-$TS"
    sed -i -E "s/^DBUSER=.*/DBUSER=$APP_ROLE/; s/^DBPASS=.*/DBPASS=$APP_PW/" .env

    # 用新账号实际连一次，确认可用
    docker exec -e PGPASSWORD="$APP_PW" "$PG" psql -h 127.0.0.1 -U "$APP_ROLE" -d "$DBNAME" -At -c "select count(*) from domain" </dev/null >/dev/null
    echo "    新账号连接正常"
fi

echo "==> pg_hba：本地与回环地址改为密码认证"
HBA=postgresql-data/pg_hba.conf
cp -a "$HBA" "$HBA.bak-$TS"
sed -i -E 's/^((local|host)[[:space:]].*[[:space:]])trust[[:space:]]*$/\1scram-sha-256/' "$HBA"
docker exec -e PGPASSWORD="$SUPER_PW" "$PG" psql -h 127.0.0.1 -U "$SUPER_USER" -d "$DBNAME" -At -c "select pg_reload_conf()" </dev/null >/dev/null \
  || docker exec "$PG" psql -U "$SUPER_USER" -d "$DBNAME" -At -c "select pg_reload_conf()" </dev/null >/dev/null
trust_left=$(docker exec -e PGPASSWORD="$SUPER_PW" "$PG" psql -h 127.0.0.1 -U "$SUPER_USER" -d "$DBNAME" -At -c "select count(*) from pg_hba_file_rules where auth_method = 'trust'" </dev/null)
echo "    剩余 trust 规则：$trust_left"
if docker exec "$PG" psql -U "$SUPER_USER" -d "$DBNAME" -At -c "select 1" </dev/null >/dev/null 2>&1; then
    echo "错误：免密仍能以超级用户连库" >&2; exit 1
fi
echo "    免密连接已被拒绝"

# postfix 的 6 个 virtual_* 查表配置由容器启动脚本按 .env 重新生成；下面这几个归 core 管
# （中继用的两个，以及邮件协议加固用的发信人绑定、等值别名两个）。旧版 core 只在文件缺失时创建，
# 账号换了也不会更新——漏改会让收信、认证发信或开启中继的机器外发全部 451。
CORE_SQL_MAPS="pgsql_sender_relay_maps pgsql_sender_transport_maps pgsql_sender_login_maps pgsql_virtual_alias_maps_exact"
echo "==> 同步 core 管理的 postfix 查表配置中的数据库账号"
CUR_USER=$(env_get DBUSER)
CUR_PASS=$(env_get DBPASS)
for m in $CORE_SQL_MAPS; do
    f="conf/postfix/sql/$m.cf"
    [ -f "$f" ] || continue
    cp -a "$f" "$f.bak-$TS"
    chmod 600 "$f.bak-$TS"
    U="$CUR_USER" P="$CUR_PASS" N="$DBNAME" awk '
        /^user[ \t]*=/     {print "user = " ENVIRON["U"]; next}
        /^password[ \t]*=/ {print "password = " ENVIRON["P"]; next}
        /^dbname[ \t]*=/   {print "dbname = " ENVIRON["N"]; next}
        {print}' "$f" > "$f.tmp-$TS"
    cat "$f.tmp-$TS" > "$f"
    rm -f "$f.tmp-$TS"
    echo "    已更新 $f"
done

echo "==> 重建使用数据库的服务"
docker compose up -d --force-recreate core-billionmail postfix-billionmail dovecot-billionmail rspamd-billionmail webmail-billionmail </dev/null

echo "==> 验证 postfix 能用新账号查表"
sleep 10
for m in $CORE_SQL_MAPS; do
    [ -f "conf/postfix/sql/$m.cf" ] || continue
    # postmap -q 没查到和连库失败的退出码都是 1，只能看输出：查询成功时不会有 warning/fatal
    out=$(docker compose exec -T postfix-billionmail postmap -q "postmaster@example.invalid" "pgsql:/etc/postfix/sql/$m.cf" </dev/null 2>&1 || true)
    if printf '%s' "$out" | grep -qE 'warning:|fatal:'; then
        echo "错误：postfix 用 $m.cf 查表失败，收发信可能被 451 拒绝：" >&2
        printf '%s\n' "$out" | head -3 >&2
        exit 1
    fi
    echo "    $m 查询正常"
done
echo "完成。超级用户凭据保存在 $SUPER_FILE（仅 root 可读）。"
