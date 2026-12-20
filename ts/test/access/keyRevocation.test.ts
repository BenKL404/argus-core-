import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { backupPath, parseRead, parseWrite, readScript, safePath, shQuote, withoutKey, writeScript } from '../../src/access/keyRevocation'
import { fingerprintOf } from '../../src/access/authorizedKeys'

// Deux clés ed25519 fictives (32 octets chacune) : seule la forme compte.
const blobOf = (fill: number) => {
  const name = Buffer.from('ssh-ed25519')
  const len = (n: number) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
  return Buffer.concat([len(name.length), name, len(32), Buffer.alloc(32, fill)]).toString('base64')
}
const A = blobOf(1)
const B = blobOf(2)
const fpA = fingerprintOf('ssh-ed25519', A)!
const fpB = fingerprintOf('ssh-ed25519', B)!

const sh = (script: string) => spawnSync('sh', ['-s'], { input: script, encoding: 'utf8' }).stdout

describe('withoutKey', () => {
  it('retire chaque ligne de la clé, options comprises, et laisse le reste à l\'octet près', () => {
    const content = Buffer.from(`# équipe\r\nssh-ed25519 ${A} marie@poste\r\n\nfrom="10.0.0.0/8",restrict ssh-ed25519 ${A} marie\nssh-ed25519 ${B} paul\nligne illisible\nssh-ed25519 ${A}`)
    const r = withoutKey(content, fpA)
    expect(r.removed).toEqual([2, 4, 7])
    expect(r.content.toString()).toBe(`# équipe\r\n\nssh-ed25519 ${B} paul\nligne illisible\n`)
  })

  it('ne touche à rien quand la clé est absente', () => {
    const content = Buffer.from(`ssh-ed25519 ${B} paul\n`)
    const r = withoutKey(content, fpA)
    expect(r.removed).toEqual([])
    expect(r.content.equals(content)).toBe(true)
  })

  it('ne retire pas une ligne commentée qui contient la clé', () => {
    expect(withoutKey(Buffer.from(`# ssh-ed25519 ${A} ancienne\n`), fpA).removed).toEqual([])
  })
})

describe('chemins et guillemets', () => {
  it('refuse un chemin relatif ou avec un retour à la ligne', () => {
    expect(safePath('/home/a/.ssh/authorized_keys')).toBe(true)
    expect(safePath('.ssh/authorized_keys')).toBe(false)
    expect(safePath('/home/a\n/x')).toBe(false)
  })

  it('cite une apostrophe sans rien laisser interpréter', () => {
    expect(sh(`printf '%s' ${shQuote(`a'b $(echo x) \`y\``)}`)).toBe(`a'b $(echo x) \`y\``)
  })

  it('date la copie à la seconde', () => {
    expect(backupPath('/h/.ssh/authorized_keys', new Date(2026, 11, 17, 9, 5, 3))).toBe('/h/.ssh/authorized_keys.argus-20261217-090503')
  })
})

describe('scripts, exécutés par sh', () => {
  let dir: string
  let file: string
  beforeEach(() => {
    dir = mkdtempSync(path.join(tmpdir(), "revoke l'test-"))
    file = path.join(dir, 'authorized_keys')
    writeFileSync(file, `ssh-ed25519 ${A} marie\nssh-ed25519 ${B} paul\n`)
    chmodSync(file, 0o640)
  })
  afterEach(() => rmSync(dir, { recursive: true, force: true }))

  const revoke = (target = file) => {
    const read = parseRead(sh(readScript(target)))
    if (!read.ok) throw new Error(read.reason)
    const next = withoutKey(read.content, fpA)
    const backup = backupPath(target)
    return { outcome: parseWrite(sh(writeScript(target, backup, read.content, next.content))), backup }
  }

  it('retire la clé, garde les droits du fichier et laisse une copie identique à l\'original', () => {
    const original = readFileSync(file)
    const { outcome, backup } = revoke()
    expect(outcome).toBe('done')
    expect(readFileSync(file, 'utf8')).toBe(`ssh-ed25519 ${B} paul\n`)
    expect(statSync(file).mode & 0o777).toBe(0o640)
    expect(readFileSync(backup).equals(original)).toBe(true)
  })

  it('n\'écrit rien si le fichier a changé depuis la lecture', () => {
    const read = parseRead(sh(readScript(file)))
    if (!read.ok) throw new Error(read.reason)
    writeFileSync(file, `ssh-ed25519 ${A} marie\nssh-ed25519 ${B} paul\nssh-ed25519 ${A} ajoutée\n`)
    const backup = backupPath(file)
    expect(parseWrite(sh(writeScript(file, backup, read.content, withoutKey(read.content, fpA).content)))).toBe('changed')
    expect(readFileSync(file, 'utf8')).toContain('ajoutée')
    expect(existsSync(backup)).toBe(false)
  })

  it('n\'écrase jamais une copie existante', () => {
    const read = parseRead(sh(readScript(file)))
    if (!read.ok) throw new Error(read.reason)
    const backup = backupPath(file)
    writeFileSync(backup, 'autre')
    expect(parseWrite(sh(writeScript(file, backup, read.content, withoutKey(read.content, fpA).content)))).toBe('backupExists')
    expect(readFileSync(file, 'utf8')).toContain('marie')
  })

  it('écrit à travers un lien symbolique sans le remplacer', () => {
    const real = path.join(dir, 'real_keys')
    writeFileSync(real, readFileSync(file))
    rmSync(file)
    symlinkSync(real, file)
    expect(revoke().outcome).toBe('done')
    expect(readFileSync(real, 'utf8')).toBe(`ssh-ed25519 ${B} paul\n`)
  })

  it('vide le fichier si c\'était la seule clé, sans le supprimer', () => {
    writeFileSync(file, `ssh-ed25519 ${A} marie\n`)
    expect(revoke().outcome).toBe('done')
    expect(readFileSync(file, 'utf8')).toBe('')
  })

  it('dit pourquoi il ne peut pas lire', () => {
    expect(parseRead(sh(readScript(path.join(dir, 'absent'))))).toEqual({ ok: false, reason: 'missing' })
  })

  it('garde l\'empreinte B intacte', () => {
    revoke()
    expect(withoutKey(readFileSync(file), fpB).removed).toEqual([1])
  })
})
