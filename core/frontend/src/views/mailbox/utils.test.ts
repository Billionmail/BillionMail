import { describe, it, expect } from 'vitest'
import { getStatusUpdateParams } from './utils'
import type { MailBox } from './interface'

const row: MailBox = {
  name: '',
  username: 'user1@example.com',
  password: 'Abcdefg1',
  password_encode: '',
  full_name: 'User One',
  is_admin: 0,
  maildir: 'user1@example.com/',
  mx: '',
  quota: 5242880,
  local_part: 'user1',
  domain: 'example.com',
  create_time: 0,
  update_time: 0,
  active: 1,
  used_quota: 0,
  quota_active: 0,
}

describe('getStatusUpdateParams', () => {
  // #348: the status switch failed because local_part was not sent
  it('sends the local_part the update API requires', () => {
    expect(getStatusUpdateParams(row, 0)).toMatchObject({
      local_part: 'user1',
      domain: 'example.com',
      active: 0,
    })
  })

  it('keeps the quota switch of the row', () => {
    expect(getStatusUpdateParams(row, 0).quota_active).toBe(0)
  })

  it('passes the other mailbox fields through unchanged', () => {
    expect(getStatusUpdateParams(row, 1)).toEqual({
      full_name: 'User One',
      local_part: 'user1',
      domain: 'example.com',
      password: 'Abcdefg1',
      quota: 5242880,
      quota_active: 0,
      isAdmin: 0,
      active: 1,
    })
  })
})
