import { describe, it, expect } from 'vitest'
import { spawnSync } from 'node:child_process'
import { parseSessions, SESSIONS_SCRIPT } from '../../src/access/sshSessions'

describe('parseSessions', () => {
  it('lit les sessions, leur âge et leur adresse, sans la session d\'Argus ni les processus [priv]', () => {
    const out = [
      '@@UPTIME 1000.50',
      '@@HZ 100',
      '@@SELF 300',
      '@@S 200 40000 sshd: marie@pts/0 ',
      '@@S 210 90000 sshd-session: deploy@notty ',
      '@@S 300 99000 sshd: tester@notty ',
      '@@S 190 39000 sshd: marie [priv] ',
      '@@C 200 203.0.113.7 51022 10.0.0.5 22',
      '@@C 200 203.0.113.7 51022 10.0.0.5 22',
    ].join('\n')
    const r = parseSessions(out)
    expect(r).toEqual({
      ok: true,
      sessions: [
        { pid: 200, account: 'marie', tty: 'pts/0', seconds: 601, from: '203.0.113.7' },
        { pid: 210, account: 'deploy', tty: null, seconds: 101, from: null },
      ],
    })
  })

  it('dit quand /proc manque', () => {
    expect(parseSessions('@@NOPROC\n')).toEqual({ ok: false, reason: 'noproc' })
    expect(parseSessions('')).toEqual({ ok: false, reason: 'unexpected' })
  })

  it.runIf(process.platform === 'linux')('tourne sous sh sans erreur', () => {
    const r = spawnSync('sh', ['-s'], { input: SESSIONS_SCRIPT, encoding: 'utf8' })
    expect(r.stderr).toBe('')
    expect(r.stdout).toMatch(/^@@UPTIME [\d.]+$/m)
    expect(parseSessions(r.stdout).ok).toBe(true)
  })
})
