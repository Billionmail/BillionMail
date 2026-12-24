export interface MailSettings {
	email: string
	name: string
	host: string
	password?: string
	imaps?: number
	submission?: number
}

// UUIDv5 in the DNS namespace, matching make-mail-setup.py.
async function stableUUID(seed: string) {
	const dns = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]
	const input = new Uint8Array([...dns, ...new TextEncoder().encode(seed)])
	const bytes = new Uint8Array(await crypto.subtle.digest('SHA-1', input), 0, 16)
	bytes[6] = (bytes[6] & 15) | 0x50
	bytes[8] = (bytes[8] & 63) | 0x80
	const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
	return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-').toUpperCase()
}

function escapeXml(value: string) {
	return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
		.replaceAll('"', '&quot;').replaceAll("'", '&apos;').replaceAll('\r', '&#13;')
}

type Plist = string | number | boolean | Plist[] | { [key: string]: Plist }

function serialize(value: Plist): string {
	if (typeof value === 'string') return `<string>${escapeXml(value)}</string>`
	if (typeof value === 'number') return `<integer>${value}</integer>`
	if (typeof value === 'boolean') return `<${value}/>`
	if (Array.isArray(value)) return `<array>${value.map(serialize).join('')}</array>`
	const entries = Object.entries(value).map(([key, item]) => `<key>${escapeXml(key)}</key>${serialize(item)}`)
	return `<dict>\n${entries.join('\n')}\n</dict>`
}

export async function buildProfile({ email, name, host, password, imaps = 993, submission = 587 }: MailSettings) {
	const domain = email.split('@')[1].split('.').reverse().join('.')
	const id = `${domain}.mail.${email.replace('@', '-at-')}`
	const displayName = name.trim() || email
	const account: Record<string, Plist> = {
		PayloadType: 'com.apple.mail.managed',
		PayloadVersion: 1,
		PayloadIdentifier: id + '.account',
		PayloadUUID: await stableUUID(email + '.account'),
		PayloadDisplayName: email,
		EmailAccountType: 'EmailTypeIMAP',
		EmailAccountDescription: displayName,
		EmailAccountName: displayName,
		EmailAddress: email,
		IncomingMailServerHostName: host,
		IncomingMailServerPortNumber: imaps,
		IncomingMailServerUseSSL: true,
		IncomingMailServerUsername: email,
		IncomingMailServerAuthentication: 'EmailAuthPassword',
		OutgoingMailServerHostName: host,
		OutgoingMailServerPortNumber: submission,
		OutgoingMailServerUseSSL: true,
		OutgoingMailServerUsername: email,
		OutgoingMailServerAuthentication: 'EmailAuthPassword',
		OutgoingPasswordSameAsIncomingPassword: true,
	}
	if (password && password !== '--') {
		account.IncomingPassword = password
		account.OutgoingPassword = password
	}
	const profile = serialize({
		PayloadType: 'Configuration',
		PayloadVersion: 1,
		PayloadIdentifier: id,
		PayloadUUID: await stableUUID(email),
		PayloadDisplayName: `${displayName} email (${email})`,
		PayloadDescription: `Adds the ${email} mailbox with the correct settings.`,
		PayloadContent: [account],
	})
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">${profile}</plist>`
}
