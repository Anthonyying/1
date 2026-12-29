import { describe, expect, it } from 'vitest'
import { toQueryString } from '../api/client'
import { describeChange, formatBytes } from './format'
import { eventTypeLabel } from './labels'
import { toLines } from '../features/logs/lines'
import { isIp } from './filters'
import { nextStatuses } from './transitions'

describe('toQueryString', () => {
  it('repeats array values and skips empty ones', () => {
    expect(toQueryString({ severity: ['high', 'low'], q: '', page: 2, status: undefined })).toBe(
      '?severity=high&severity=low&page=2',
    )
  })
  it('keeps false, which is a real filter value', () => {
    expect(toQueryString({ is_false_positive: false })).toBe('?is_false_positive=false')
  })
  it('escapes user input', () => {
    expect(toQueryString({ q: 'a&b=c' })).toBe('?q=a%26b%3Dc')
  })
})

describe('describeChange', () => {
  it('does not divide by zero', () => {
    expect(describeChange(5, 0)).toBe('前一時段沒有事件')
    expect(describeChange(0, 0)).toBe('與前一時段相同')
  })
  it('reports direction', () => {
    expect(describeChange(15, 10)).toBe('比前一時段多 50%')
    expect(describeChange(5, 10)).toBe('比前一時段少 50%')
  })
})

it('formats bytes', () => {
  expect([0, 512, 1536, 52_428_800].map(formatBytes)).toEqual(['0 B', '512 B', '1.5 KB', '50.0 MB'])
})

it('only lets an administrator reopen a closed alert', () => {
  expect(nextStatuses('closed', 'user')).toEqual([])
  expect(nextStatuses('closed', 'admin')).toEqual(['investigating'])
  expect(nextStatuses('open', 'user')).not.toContain('closed')
})

it('shows unknown event types unchanged', () => {
  expect(eventTypeLabel('brute_force')).toBe('暴力破解')
  expect(eventTypeLabel('new_detector')).toBe('new_detector')
})

it('splits pasted logs without blank lines and keeps indentation', () => {
  expect(toLines('a\r\n\n  b\n   \n')).toEqual(['a', '  b'])
})

it('treats only whole addresses as IP searches', () => {
  expect(['203.0.113.5', '2001:db8::1'].every(isIp)).toBe(true)
  expect(['203.0.113', 'root', 'bastion-01'].some(isIp)).toBe(false)
})
