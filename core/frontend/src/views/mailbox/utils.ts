import type { MailBox } from './interface'

/**
 * Build the /mailbox/update payload for the status switch in the mailbox list.
 * The backend requires local_part, and quota_active defaults to 1 when it is
 * missing, so both must come from the row.
 */
export const getStatusUpdateParams = (row: MailBox, active: number) => ({
	full_name: row.full_name,
	local_part: row.local_part,
	domain: row.domain,
	password: row.password,
	quota: row.quota,
	quota_active: row.quota_active,
	isAdmin: row.is_admin,
	active,
})
