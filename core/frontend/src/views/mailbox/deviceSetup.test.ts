import { describe, expect, it } from 'vitest'
import { buildProfile } from './deviceSetup'

const settings = { email: 'a@example.com', host: 'mail.example.com', name: 'Alice' }

describe('buildProfile', () => {
	it('matches the Python DNS UUIDs and identifiers independently of server settings', async () => {
		for (const host of ['mail.example.com', 'mx.example.com']) {
			const xml = await buildProfile({ ...settings, host })
			expect(xml).toContain('140FCC60-1F57-57D1-9374-6571563ED10E')
			expect(xml).toContain('6E75F601-51C8-5AE7-84E6-939C5A337802')
			expect(xml).toContain('<string>com.example.mail.a-at-example.com.account</string>')
		}
	})

	it('escapes values and includes both passwords', async () => {
		const xml = await buildProfile({
			email: 'a&b@example.com',
			name: `A <"B">'s`,
			host: 'mx&mail',
			password: 'x<&>',
		})
		expect(xml).toContain('a&amp;b@example.com')
		expect(xml).toContain('A &lt;&quot;B&quot;&gt;&apos;s')
		expect(xml).toContain('mx&amp;mail')
		for (const direction of ['Incoming', 'Outgoing']) {
			expect(xml).toContain(`<key>${direction}Password</key><string>x&lt;&amp;&gt;</string>`)
		}
	})

	it.each([undefined, '', '--'])('omits unavailable password %s', async password => {
		const xml = await buildProfile({ ...settings, password, name: '' })
		expect(xml).not.toMatch(/<key>(Incoming|Outgoing)Password<\/key>/)
		expect(xml).toContain('<key>EmailAccountName</key><string>a@example.com</string>')
	})

	it('uses secure defaults and respects published ports', async () => {
		for (const ports of [{}, { imaps: 1993, submission: 1587 }]) {
			const xml = await buildProfile({ ...settings, ...ports })
			expect(xml).toContain(`IncomingMailServerPortNumber</key><integer>${ports.imaps ?? 993}</integer>`)
			expect(xml).toContain(`OutgoingMailServerPortNumber</key><integer>${ports.submission ?? 587}</integer>`)
			expect(xml).toContain('IncomingMailServerUseSSL</key><true/>')
			expect(xml).toContain('OutgoingMailServerUseSSL</key><true/>')
		}
	})
})
