import { describe, it, expect } from 'vitest'
import { buildWebmailUrl } from './webmail'

describe('buildWebmailUrl', () => {
	it('使用邮箱所属域名的 mail 主机', () => {
		expect(buildWebmailUrl('mail.xnexa.vip', 'https://mail.supser.de')).toBe(
			'https://mail.xnexa.vip/roundcube'
		)
	})

	it('去掉 mx 两端空白和末尾的点', () => {
		expect(buildWebmailUrl(' mail.xnexa.vip. ', 'https://mail.supser.de')).toBe(
			'https://mail.xnexa.vip/roundcube'
		)
	})

	it('mx 为空时退回当前访问的地址', () => {
		expect(buildWebmailUrl('', 'https://mail.supser.de')).toBe('https://mail.supser.de/roundcube')
		expect(buildWebmailUrl(undefined, 'https://mail.supser.de')).toBe(
			'https://mail.supser.de/roundcube'
		)
	})

	it('mx 不是合法主机名时退回当前访问的地址', () => {
		expect(buildWebmailUrl('mail.x.vip/evil', 'https://mail.supser.de')).toBe(
			'https://mail.supser.de/roundcube'
		)
		expect(buildWebmailUrl('mail x.vip', 'https://mail.supser.de')).toBe(
			'https://mail.supser.de/roundcube'
		)
	})
})
