import { describe, expect, it } from 'vitest'
import nacl from 'tweetnacl'
import { encodeBase64 } from 'tweetnacl-util'
import {
  AUDIT_PREFIX, decodePublicKey, decryptTeamSecret, encryptAuditCommand, encryptTeamSecret, keyFingerprint,
  memberKeyState, newTeamKey, normalizeEmail, openKeyHistory, openTeamKey, readAuditCommand, rotateTeamKey,
  sealKeyHistory, sealTeamKey,
} from '../../src/teams/teamCrypto'

describe('team key sharing', () => {
  it('seals a team key that only the recipient opens', () => {
    const alice = nacl.box.keyPair(), bob = nacl.box.keyPair()
    const teamKey = newTeamKey()
    const sealed = sealTeamKey(teamKey, bob.publicKey)
    expect(openTeamKey(sealed, bob.publicKey, bob.secretKey)).toEqual(teamKey)
    expect(() => openTeamKey(sealed, alice.publicKey, alice.secretKey)).toThrow()
  })

  it('reads the first format, boxed by the owner to themselves', () => {
    const me = nacl.box.keyPair()
    const teamKey = newTeamKey()
    const nonce = nacl.randomBytes(24)
    const old = new Uint8Array([...nonce, ...nacl.box(teamKey, nonce, me.publicKey, me.secretKey)])
    expect(old.length).toBe(72)
    expect(openTeamKey(encodeBase64(old), me.publicKey, me.secretKey)).toEqual(teamKey)
  })

  it('encrypts shared secrets under the team key', () => {
    const k = newTeamKey()
    const payload = encryptTeamSecret(k, '{"host":"203.0.113.7","password":"é€"}')
    expect(decryptTeamSecret(k, payload)).toBe('{"host":"203.0.113.7","password":"é€"}')
    expect(() => decryptTeamSecret(newTeamKey(), payload)).toThrow()
  })
})

describe('member key fingerprints', () => {
  const key = (fill: number) => encodeBase64(new Uint8Array(32).fill(fill))

  it('is SHA-512 truncated to 128 bits, in 8 groups of 4', () => {
    const fp = keyFingerprint(key(7))
    expect(fp).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/)
    const hex = Array.from(nacl.hash(new Uint8Array(32).fill(7)).slice(0, 16), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
    expect(fp.replace(/ /g, '')).toBe(hex)
    expect(keyFingerprint(key(8))).not.toBe(fp)
  })

  it('rejects anything that is not a 32-byte public key', () => {
    expect(decodePublicKey(encodeBase64(new Uint8Array(31)))).toBeNull()
    expect(decodePublicKey('not base64 !')).toBeNull()
    expect(() => keyFingerprint(encodeBase64(new Uint8Array(33)))).toThrow()
    expect(() => sealTeamKey(newTeamKey(), new Uint8Array(31))).toThrow()
  })

  it('tells unverified, unchanged and changed keys apart', () => {
    const pinned = { [normalizeEmail(' Marie@Example.com ')]: key(1) }
    expect(memberKeyState(pinned, 'marie@example.com', key(1))).toBe('verified')
    expect(memberKeyState(pinned, 'MARIE@example.com', key(2))).toBe('changed')
    expect(memberKeyState(pinned, 'paul@example.com', key(1))).toBe('unverified')
  })
})

describe('team audit log', () => {
  it('stores commands encrypted under the team key', () => {
    const k = newTeamKey()
    const stored = encryptAuditCommand(k, 'mysql -p S3cret!')
    expect(stored.startsWith(AUDIT_PREFIX)).toBe(true)
    expect(stored).not.toContain('S3cret')
    expect(readAuditCommand(k, stored)).toEqual({ kind: 'encrypted', text: 'mysql -p S3cret!' })
  })

  it('reads entries written before encryption as plain text', () => {
    expect(readAuditCommand(newTeamKey(), 'ls -la')).toEqual({ kind: 'plain', text: 'ls -la' })
    expect(readAuditCommand(null, 'ls -la')).toEqual({ kind: 'plain', text: 'ls -la' })
  })

  it('reports an entry it cannot open, never its ciphertext', () => {
    const stored = encryptAuditCommand(newTeamKey(), 'whoami')
    expect(readAuditCommand(newTeamKey(), stored)).toEqual({ kind: 'unreadable' })
    expect(readAuditCommand(null, stored)).toEqual({ kind: 'unreadable' })
    expect(readAuditCommand(newTeamKey(), AUDIT_PREFIX + 'garbage')).toEqual({ kind: 'unreadable' })
  })
})

describe('rotating the team key', () => {
  const owner = nacl.box.keyPair(), stays = nacl.box.keyPair(), leaves = nacl.box.keyPair()
  const oldKey = newTeamKey()
  const secrets = [{ serverId: 'srv-1', payload: encryptTeamSecret(oldKey, '{"password":"S3cret!"}') }]
  const before = encryptAuditCommand(oldKey, 'sudo systemctl restart nginx')

  const r = rotateTeamKey(oldKey, [], [
    { userId: 'owner', publicKey: owner.publicKey },
    { userId: 'stays', publicKey: stays.publicKey },
  ], secrets)

  it('gives a new key to the remaining members only', () => {
    expect(r.teamKey).not.toEqual(oldKey)
    expect(r.members.map((m) => m.userId)).toEqual(['owner', 'stays'])
    expect(openTeamKey(r.members[1].encryptedTeamKey, stays.publicKey, stays.secretKey)).toEqual(r.teamKey)
    for (const m of r.members) expect(() => openTeamKey(m.encryptedTeamKey, leaves.publicKey, leaves.secretKey)).toThrow()
  })

  it('re-encrypts every secret so that the old key no longer opens it', () => {
    expect(decryptTeamSecret(r.teamKey, r.secrets[0].payload)).toBe('{"password":"S3cret!"}')
    expect(() => decryptTeamSecret(oldKey, r.secrets[0].payload)).toThrow()
  })

  it('keeps the old key in a history that only the new key opens', () => {
    const history = openKeyHistory(r.teamKey, r.keyHistory)
    expect(history).toEqual([oldKey])
    expect(() => openKeyHistory(oldKey, r.keyHistory)).toThrow()
    expect(readAuditCommand([r.teamKey, ...history], before)).toEqual({ kind: 'encrypted', text: 'sudo systemctl restart nginx' })
    expect(readAuditCommand(r.teamKey, before)).toEqual({ kind: 'unreadable' })
  })

  it('stacks histories, newest first', () => {
    const r2 = rotateTeamKey(r.teamKey, openKeyHistory(r.teamKey, r.keyHistory), [{ userId: 'owner', publicKey: owner.publicKey }], r.secrets)
    expect(openKeyHistory(r2.teamKey, r2.keyHistory)).toEqual([r.teamKey, oldKey])
  })

  it('re-encrypts a secret written under an earlier key, and passes on one nothing opens', () => {
    const stale = { serverId: 'srv-2', payload: encryptTeamSecret(oldKey, 'ancien') }
    const lost = { serverId: 'srv-3', payload: encryptTeamSecret(newTeamKey(), 'perdu') }
    const r2 = rotateTeamKey(r.teamKey, [oldKey], [], [stale, lost])
    expect(decryptTeamSecret(r2.teamKey, r2.secrets[0].payload)).toBe('ancien')
    expect(r2.secrets[1]).toEqual(lost)
  })

  it('reads no history as empty and rejects a malformed one', () => {
    expect(openKeyHistory(oldKey, null)).toEqual([])
    expect(() => openKeyHistory(oldKey, sealKeyHistory(oldKey, [new Uint8Array(16)]))).toThrow()
    expect(() => openKeyHistory(oldKey, encryptTeamSecret(oldKey, '{"k":1}'))).toThrow()
  })
})
