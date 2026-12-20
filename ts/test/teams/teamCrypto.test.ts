import { describe, expect, it } from 'vitest'
import nacl from 'tweetnacl'
import { encodeBase64 } from 'tweetnacl-util'
import {
  AUDIT_PREFIX, decodePublicKey, decryptTeamSecret, encryptAuditCommand, encryptTeamSecret, keyFingerprint,
  memberKeyState, newTeamKey, normalizeEmail, openTeamKey, readAuditCommand, sealTeamKey,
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
