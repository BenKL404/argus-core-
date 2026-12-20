import nacl from 'tweetnacl'
import { decodeBase64, encodeBase64 } from 'tweetnacl-util'

/**
 * Team sharing, end to end.
 *
 * Each account has a `nacl.box` key pair (X25519, XSalsa20-Poly1305). Its
 * secret half travels only inside the account's vault-encrypted backup; the
 * server stores the public half. A team has a random 32-byte team key. Each
 * member receives it sealed to their public key (an ephemeral sender key per
 * sealing, so no sender key is needed to open it), and shared secrets are
 * encrypted under it with `nacl.secretbox`. The server only ever sees sealed
 * team keys and secretbox payloads.
 *
 * The one thing the server could still substitute is a member's public key.
 * That is why a key received from the server is only used after its
 * fingerprint has been compared out of band (see `keyFingerprint`), and why
 * verified keys are pinned per email address (`memberKeyState`).
 */

const PK = nacl.box.publicKeyLength // 32
const NONCE = nacl.box.nonceLength // 24

/** A fresh random team key. */
export const newTeamKey = (): Uint8Array => nacl.randomBytes(nacl.secretbox.keyLength)

/** Decodes a `nacl.box` public key in base64; `null` if it isn't one. */
export const decodePublicKey = (publicKeyB64: string): Uint8Array | null => {
  try {
    const raw = decodeBase64(publicKeyB64)
    return raw.length === PK ? raw : null
  } catch {
    return null
  }
}

/**
 * Seals `teamKey` to `recipientPublicKey`:
 * `base64(ephemeralPublicKey(32) ‖ nonce(24) ‖ box(teamKey))`.
 */
export const sealTeamKey = (teamKey: Uint8Array, recipientPublicKey: Uint8Array): string => {
  if (recipientPublicKey.length !== PK) throw new Error('Invalid public key')
  const eph = nacl.box.keyPair()
  const nonce = nacl.randomBytes(NONCE)
  const boxed = nacl.box(teamKey, nonce, recipientPublicKey, eph.secretKey)
  const out = new Uint8Array(PK + NONCE + boxed.length)
  out.set(eph.publicKey)
  out.set(nonce, PK)
  out.set(boxed, PK + NONCE)
  eph.secretKey.fill(0)
  return encodeBase64(out)
}

/**
 * Opens a sealed team key with the account's own key pair. Also reads the
 * first format, `nonce(24) ‖ box(teamKey)` boxed by the owner to themselves
 * (72 bytes in all), which early builds wrote for the team creator.
 */
export const openTeamKey = (sealedB64: string, myPublicKey: Uint8Array, mySecretKey: Uint8Array): Uint8Array => {
  const payload = decodeBase64(sealedB64)
  if (payload.length === NONCE + 32 + nacl.box.overheadLength) {
    const key = nacl.box.open(payload.slice(NONCE), payload.slice(0, NONCE), myPublicKey, mySecretKey)
    if (!key) throw new Error('Failed to decrypt team key (old format)')
    return key
  }
  if (payload.length < PK + NONCE + nacl.box.overheadLength) throw new Error('Failed to decrypt team key')
  const key = nacl.box.open(payload.slice(PK + NONCE), payload.slice(PK, PK + NONCE), payload.slice(0, PK), mySecretKey)
  if (!key) throw new Error('Failed to decrypt team key')
  return key
}

/** Encrypts a shared secret (UTF-8 text) under the team key: `base64(nonce(24) ‖ secretbox)`. */
export const encryptTeamSecret = (teamKey: Uint8Array, plaintext: string): string => {
  const nonce = nacl.randomBytes(nacl.secretbox.nonceLength)
  const boxed = nacl.secretbox(new TextEncoder().encode(plaintext), nonce, teamKey)
  const out = new Uint8Array(nonce.length + boxed.length)
  out.set(nonce)
  out.set(boxed, nonce.length)
  return encodeBase64(out)
}

/**
 * Opens what `encryptTeamSecret` produced. Given several keys (the current
 * team key first, then the earlier ones from `openKeyHistory`), tries each.
 */
export const decryptTeamSecret = (teamKey: Uint8Array | Uint8Array[], payloadB64: string): string => {
  const payload = decodeBase64(payloadB64)
  const n = nacl.secretbox.nonceLength
  for (const key of Array.isArray(teamKey) ? teamKey : [teamKey]) {
    const plain = nacl.secretbox.open(payload.slice(n), payload.slice(0, n), key)
    if (plain) return new TextDecoder().decode(plain)
  }
  throw new Error('Failed to decrypt team secret')
}

// ── Team audit log ───────────────────────────────────────────────────────────

/**
 * Marks an audit entry encrypted under the team key. Entries written before
 * encryption have no prefix and are plain text.
 */
export const AUDIT_PREFIX = 'argus-enc:v1:'

/**
 * A command typed on a shared server, as stored in the team audit log:
 * `AUDIT_PREFIX + encryptTeamSecret(teamKey, command)`. The server keeps who,
 * when and on which shared server; only team members can read what.
 */
export const encryptAuditCommand = (teamKey: Uint8Array, command: string): string =>
  AUDIT_PREFIX + encryptTeamSecret(teamKey, command)

export type AuditCommand =
  | { kind: 'encrypted'; text: string }
  | { kind: 'plain'; text: string }
  | { kind: 'unreadable' }

/**
 * Reads a stored audit entry: decrypted, plain (written before encryption), or
 * unreadable. Entries written before a rotation need the earlier keys too.
 */
export const readAuditCommand = (teamKey: Uint8Array | Uint8Array[] | null, stored: string): AuditCommand => {
  if (!stored.startsWith(AUDIT_PREFIX)) return { kind: 'plain', text: stored }
  if (!teamKey || (Array.isArray(teamKey) && teamKey.length === 0)) return { kind: 'unreadable' }
  try {
    return { kind: 'encrypted', text: decryptTeamSecret(teamKey, stored.slice(AUDIT_PREFIX.length)) }
  } catch {
    return { kind: 'unreadable' }
  }
}

// ── Rotating the team key ────────────────────────────────────────────────────

const KEY = nacl.secretbox.keyLength // 32

/**
 * The team's earlier keys, newest first, encrypted under the current team key:
 * `encryptTeamSecret(teamKey, JSON array of base64 keys)`. Members need them to
 * read audit entries (and any secret) written before a rotation; a removed
 * member, who never receives the new key, cannot open it.
 */
export const sealKeyHistory = (teamKey: Uint8Array, previousKeys: Uint8Array[]): string =>
  encryptTeamSecret(teamKey, JSON.stringify(previousKeys.map((k) => encodeBase64(k))))

/** Opens what `sealKeyHistory` produced; no history yet gives `[]`. */
export const openKeyHistory = (teamKey: Uint8Array, sealed: string | null | undefined): Uint8Array[] => {
  if (!sealed) return []
  const list: unknown = JSON.parse(decryptTeamSecret(teamKey, sealed))
  if (!Array.isArray(list)) throw new Error('Invalid key history')
  return list.map((k) => {
    const raw = typeof k === 'string' ? decodeBase64(k) : null
    if (!raw || raw.length !== KEY) throw new Error('Invalid key history')
    return raw
  })
}

export interface TeamRotation {
  teamKey: Uint8Array
  /** The new team key sealed to each remaining member. */
  members: { userId: string; encryptedTeamKey: string }[]
  /** Every shared secret, under the new key. */
  secrets: { serverId: string; payload: string }[]
  /** `sealKeyHistory(newKey, [current, ...history])`. */
  keyHistory: string
}

/**
 * Replaces the team key when members leave: a fresh key, sealed to each
 * remaining member's public key, every shared secret re-encrypted under it, and
 * the replaced keys kept in the sealed history. A secret that no known key
 * opens is passed on unchanged rather than dropped.
 *
 * The public keys must be ones the caller trusts (pinned, §4.1): whoever holds
 * a key in `members` receives the new team key.
 */
export const rotateTeamKey = (
  current: Uint8Array,
  history: Uint8Array[],
  members: { userId: string; publicKey: Uint8Array }[],
  secrets: { serverId: string; payload: string }[],
): TeamRotation => {
  const teamKey = newTeamKey()
  const known = [current, ...history]
  return {
    teamKey,
    members: members.map((m) => ({ userId: m.userId, encryptedTeamKey: sealTeamKey(teamKey, m.publicKey) })),
    secrets: secrets.map((s) => {
      let plain: string
      try { plain = decryptTeamSecret(known, s.payload) } catch { return s }
      return { serverId: s.serverId, payload: encryptTeamSecret(teamKey, plain) }
    }),
    keyHistory: sealKeyHistory(teamKey, known),
  }
}

// ── Verifying a member's public key ──────────────────────────────────────────

/** An email address as used to pin keys. */
export const normalizeEmail = (email: string): string => email.trim().toLowerCase()

/**
 * Fingerprint of a public key: SHA-512 of its 32 bytes, first 16 bytes
 * (128 bits), upper-case hex in 8 groups of 4. Shown to the person adding a
 * member, and to the member on their own Teams page, to be compared out of band.
 */
export const keyFingerprint = (publicKeyB64: string): string => {
  const raw = decodePublicKey(publicKeyB64)
  if (!raw) throw new Error('Invalid public key')
  const hex = Array.from(nacl.hash(raw).slice(0, 16), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
  return hex.match(/.{4}/g)!.join(' ')
}

export type MemberKeyState = 'unverified' | 'verified' | 'changed'

/** Where the key the server announces for this address stands against the pinned ones. */
export const memberKeyState = (pinned: Record<string, string>, email: string, publicKeyB64: string): MemberKeyState => {
  const known = pinned[normalizeEmail(email)]
  if (!known) return 'unverified'
  return known === publicKeyB64 ? 'verified' : 'changed'
}
