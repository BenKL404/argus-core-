import { parseKeyLine } from './authorizedKeys'

// Révocation d'une clé : retirer ses lignes d'un fichier authorized_keys.
//
// C'est la seule écriture de l'inventaire des accès, et elle se fait en deux
// temps. Le fichier est d'abord lu tel quel (en base64, octet pour octet) ; les
// lignes à retirer sont choisies ici, avec le même analyseur que l'inventaire.
// Le second script ne réécrit le fichier que s'il est encore identique à ce qui
// a été lu, après en avoir laissé une copie à côté. Il écrit sur place (cat >)
// plutôt que de remplacer le fichier : propriétaire, droits, ACL, contexte
// SELinux et lien symbolique éventuel restent ceux d'origine.

export const REVOKE_COMMAND = 'sh -s'

/** Chemin utilisable dans un script : absolu, sans retour à la ligne ni octet nul. */
export function safePath(path: string): boolean {
  return path.startsWith('/') && !/[\n\r\0]/.test(path) && path.length < 4096
}

/** Entre apostrophes pour sh : rien n'y est interprété, sauf l'apostrophe elle-même. */
export const shQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

/** Lecture du fichier : son contenu exact, ou la raison pour laquelle on ne peut pas y écrire. */
export function readScript(file: string): string {
  return [
    `F=${shQuote(file)}`,
    '[ -f "$F" ] || { echo "@@MISSING"; exit 0; }',
    '{ [ -r "$F" ] && [ -w "$F" ] && [ -w "$(dirname "$F")" ]; } || { echo "@@DENIED"; exit 0; }',
    'command -v base64 >/dev/null 2>&1 || { echo "@@NOBASE64"; exit 0; }',
    'echo "@@CONTENT"; base64 < "$F"; echo "@@END"',
  ].join('\n') + '\n'
}

export type ReadResult =
  | { ok: true; content: Buffer }
  | { ok: false; reason: 'missing' | 'denied' | 'nobase64' | 'unexpected' }

export function parseRead(stdout: string): ReadResult {
  if (stdout.includes('@@MISSING')) return { ok: false, reason: 'missing' }
  if (stdout.includes('@@DENIED')) return { ok: false, reason: 'denied' }
  if (stdout.includes('@@NOBASE64')) return { ok: false, reason: 'nobase64' }
  const m = /@@CONTENT\n([\s\S]*?)@@END/.exec(stdout)
  if (!m) return { ok: false, reason: 'unexpected' }
  return { ok: true, content: Buffer.from(m[1].replace(/\s+/g, ''), 'base64') }
}

/**
 * Retire du contenu les lignes dont la clé a cette empreinte, et rien d'autre :
 * commentaires, lignes vides, fins de ligne (\n ou \r\n) et lignes non
 * reconnues restent à l'octet près.
 */
export function withoutKey(content: Buffer, fingerprint: string): { content: Buffer; removed: number[] } {
  const text = content.toString('latin1') // octet pour octet : rien n'est réencodé
  const parts = text.split(/(?<=\n)/)
  const removed: number[] = []
  const kept = parts.filter((raw, i) => {
    const line = Buffer.from(raw.replace(/\r?\n$/, ''), 'latin1').toString('utf8').trim()
    if (!line || line.startsWith('#')) return true
    if (parseKeyLine(line)?.fingerprint !== fingerprint) return true
    removed.push(i + 1)
    return false
  })
  return { content: Buffer.from(kept.join(''), 'latin1'), removed }
}

const b64 = (buf: Buffer) => (buf.toString('base64').match(/.{1,76}/g) ?? []).join('\n')

/**
 * Réécriture : refuse si le fichier a changé depuis la lecture, refuse si la
 * copie existe déjà, puis copie (cp -p) et écrit sur place.
 */
export function writeScript(file: string, backup: string, before: Buffer, after: Buffer): string {
  return [
    `F=${shQuote(file)}`,
    `B=${shQuote(backup)}`,
    'umask 077',
    // Comparaison par le base64 des deux contenus : ni cmp ni sha256sum, absents de certains systèmes.
    'expected=$(base64 -d <<\'@@B64\' | base64',
    b64(before),
    '@@B64',
    ')',
    '[ "$(base64 < "$F")" = "$expected" ] || { echo "@@CHANGED"; exit 0; }',
    '[ -e "$B" ] && { echo "@@BACKUPEXISTS"; exit 0; }',
    'cp -p "$F" "$B" || { echo "@@BACKUPFAILED"; exit 0; }',
    'base64 -d > "$F" <<\'@@B64\' || { cat "$B" > "$F"; echo "@@WRITEFAILED"; exit 0; }',
    b64(after),
    '@@B64',
    'echo "@@DONE"',
  ].join('\n') + '\n'
}

export type WriteOutcome = 'done' | 'changed' | 'backupExists' | 'backupFailed' | 'writeFailed' | 'unexpected'

export function parseWrite(stdout: string): WriteOutcome {
  if (stdout.includes('@@DONE')) return 'done'
  if (stdout.includes('@@CHANGED')) return 'changed'
  if (stdout.includes('@@BACKUPEXISTS')) return 'backupExists'
  if (stdout.includes('@@BACKUPFAILED')) return 'backupFailed'
  if (stdout.includes('@@WRITEFAILED')) return 'writeFailed'
  return 'unexpected'
}

/** Copie à côté du fichier, datée à la seconde : `authorized_keys.argus-20261217-101200`. */
export function backupPath(file: string, now = new Date()): string {
  const p = (n: number) => String(n).padStart(2, '0')
  const stamp = `${now.getFullYear()}${p(now.getMonth() + 1)}${p(now.getDate())}-${p(now.getHours())}${p(now.getMinutes())}${p(now.getSeconds())}`
  return `${file}.argus-${stamp}`
}
