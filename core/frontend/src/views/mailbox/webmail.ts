// 主机名：点分的字母数字和连字符标签，不允许路径、端口、空白等其他字符
const HOSTNAME_PATTERN = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/

/**
 * 生成邮箱登录信息里的 WebMail 地址：优先用邮箱所属域名的 mail 主机（后端按 FormatMX 给出），
 * 这样复制给用户的是他自己域名下的地址；mx 缺失或不合法时退回当前访问的地址。
 */
export function buildWebmailUrl(mx: string | undefined, fallbackOrigin: string): string {
	const host = (mx || '').trim().replace(/\.$/, '')
	if (host && HOSTNAME_PATTERN.test(host)) {
		return `https://${host}/roundcube`
	}
	return `${fallbackOrigin}/roundcube`
}
