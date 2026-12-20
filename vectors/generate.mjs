// Vecteurs de test du coffre, produits par une implémentation indépendante
// (Node `crypto`) à partir de PROTOCOL.md. Entrées fixes : le résultat est
// reproductible. Usage : node vectors/generate.mjs > vectors/vault.json
import crypto from 'node:crypto'

const hex = (s) => Buffer.from(s, 'hex')
const b64 = (b) => Buffer.from(b).toString('base64')

const seal = (key, iv, plain) => {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([c.update(plain), c.final()])
  return { iv, tag: c.getAuthTag(), ct }
}

const argon2id = (secret, salt, m, t, p) =>
  crypto.argon2Sync('argon2id', { message: Buffer.from(secret.normalize('NFKC')), nonce: salt, memory: m, passes: t, parallelism: p, tagLength: 32 })

const scrypt = (secret, salt) =>
  crypto.scryptSync(secret.normalize('NFKC'), salt, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })

const wrapArgon = (secret, dek, salt, iv, m = 19456, t = 2, p = 1) => {
  const s = seal(argon2id(secret, salt, m, t, p), iv, dek)
  return { kdf: 'argon2id', m, t, p, salt: b64(salt), iv: b64(s.iv), tag: b64(s.tag), ct: b64(s.ct) }
}

const wrapScrypt = (secret, dek, salt, iv) => {
  const s = seal(scrypt(secret, salt), iv, dek)
  return { salt: b64(salt), iv: b64(s.iv), tag: b64(s.tag), ct: b64(s.ct) }
}

const encrypt = (dek, iv, text) => {
  const s = seal(dek, iv, Buffer.from(text, 'utf8'))
  return b64(Buffer.concat([s.iv, s.tag, s.ct]))
}

const normRk = (k) => k.replace(/[^A-Za-z0-9]/g, '').toUpperCase()

const dek = hex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')
const password = 'Mot de passe maître é' // NFC « é »
const passwordNfd = 'Mot de passe maître é' // même texte en NFD
const recoveryKey = 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789'

const vectors = {
  description: 'Argus vault test vectors. All byte strings are standard base64 unless named *_hex.',
  dek_hex: dek.toString('hex'),
  password,
  password_nfd: passwordNfd,
  recovery_key: recoveryKey,
  recovery_key_typed: 'abcd efgh jklm npqr stuv wxyz 2345 6789',
  material_v2: {
    v: 2,
    pw: wrapArgon(password, dek, hex('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf'), hex('b0b1b2b3b4b5b6b7b8b9babb')),
    rk: wrapArgon(normRk(recoveryKey), dek, hex('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf'), hex('d0d1d2d3d4d5d6d7d8d9dadb')),
  },
  material_v1_scrypt: {
    v: 1,
    pw: wrapScrypt(password, dek, hex('e0e1e2e3e4e5e6e7e8e9eaebecedeeef'), hex('f0f1f2f3f4f5f6f7f8f9fafb')),
    rk: wrapScrypt(normRk(recoveryKey), dek, hex('101112131415161718191a1b1c1d1e1f'), hex('202122232425262728292a2b')),
  },
  material_out_of_bounds: {
    v: 2,
    pw: { ...wrapArgon(password, dek, hex('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf'), hex('b0b1b2b3b4b5b6b7b8b9babb')), m: 4 * 1024 * 1024 },
    rk: wrapArgon(normRk(recoveryKey), dek, hex('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf'), hex('d0d1d2d3d4d5d6d7d8d9dadb')),
  },
  data: {
    plaintext: 'ssh-password: Ex€mple',
    ciphertext: encrypt(dek, hex('303132333435363738393a3b'), 'ssh-password: Ex€mple'),
  },
  legacy_guest: {
    plaintext: 'ancienne donnée invité',
    ciphertext: (() => {
      const k = Buffer.alloc(32); Buffer.from('lk-vault-local-transparent-key').copy(k)
      return encrypt(k, hex('404142434445464748494a4b'), 'ancienne donnée invité')
    })(),
  },
}

process.stdout.write(JSON.stringify(vectors, null, 2) + '\n')
