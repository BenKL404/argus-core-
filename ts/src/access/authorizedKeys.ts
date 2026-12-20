import { createHash } from 'node:crypto'
import type { AccessScan, AuthorizedKey, SshdPolicy } from './access'

export type { AccessScan, AuthorizedKey, SshdPolicy }

// Inventaire des accès : les clés SSH autorisées sur un serveur.
//
// Lecture seule. Le script ne modifie rien, ne demande aucun mot de passe et
// ne passe pas par sudo : il lit ce que le compte de connexion peut lire et
// signale le reste comme non vérifiable, plutôt que de le taire.

/**
 * Script envoyé tel quel au serveur (aucune donnée de l'utilisateur dedans),
 * sur l'entrée standard de `sh -s` pour ne pas dépendre du shell de connexion.
 * Une ligne `@@…` ouvre chaque bloc ; le contenu d'un fichier va jusqu'à `@@END`.
 */
export const SCAN_COMMAND = 'sh -s'

export const SCAN_SCRIPT = [
  'printf "@@WHO %s %s\\n" "$(id -un 2>/dev/null)" "$(id -u 2>/dev/null)"',
  // Identité de la machine, pour réunir les entrées de l'inventaire qui y mènent.
  'printf "@@MACHINEID %s\\n" "$(cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null)"',
  'printf "@@HOSTNAME %s\\n" "$(hostname 2>/dev/null || uname -n 2>/dev/null)"',
  'for f in /etc/ssh/ssh_host_*_key.pub; do [ -r "$f" ] && printf "@@HOSTKEY %s\\n" "$(cat "$f")"; done',
  // Réglages effectifs de sshd : seul root peut les demander (sshd lit ses clés d'hôte).
  'if [ "$(id -u 2>/dev/null)" = 0 ]; then for d in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do',
  '  [ -x "$d" ] || continue',
  '  if out=$("$d" -T 2>/dev/null); then printf "@@SSHDT\\n%s\\n@@END\\n" "$out"; fi; break',
  'done; fi',
  // Les fichiers eux-mêmes : à défaut de sshd -T, et pour voir les blocs Match.
  'if [ -d /etc/ssh/sshd_config.d ] && [ ! -r /etc/ssh/sshd_config.d ]; then printf "@@CONFDENIED /etc/ssh/sshd_config.d\\n"; fi',
  'for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do',
  '  [ -e "$f" ] || continue',
  '  if [ -r "$f" ]; then printf "@@CONF %s\\n" "$f"; cat "$f"; printf "\\n@@END\\n"; else printf "@@CONFDENIED %s\\n" "$f"; fi',
  'done',
  // Comptes venus d'un annuaire : getent ne les énumère pas toujours.
  'printf "@@NSS %s\\n" "$(grep -s "^[[:space:]]*passwd:" /etc/nsswitch.conf | head -n 1)"',
  // Mots de passe utilisables (root seulement) : verrouillés par ! ou *, vides refusés par défaut.
  'if [ -r /etc/shadow ]; then printf "@@SHADOW\\n"; while IFS=: read -r u h _; do',
  '  case "$h" in "!"*|"*"*|"") ;; *) printf "@@PW %s\\n" "$u";; esac',
  'done < /etc/shadow; fi',
  '{ getent passwd 2>/dev/null || cat /etc/passwd; } | while IFS=: read -r u _ _ _ _ home _; do',
  '  [ -n "$u" ] || continue',
  '  printf "@@ACCT %s\\n" "$u"',
  '  [ -n "$home" ] || continue',
  '  if [ -d "$home" ] && [ ! -x "$home" ]; then printf "@@NOACCESS %s %s\\n" "$u" "$home"; continue; fi',
  '  if [ -d "$home/.ssh" ] && [ ! -x "$home/.ssh" ]; then printf "@@NOACCESS %s %s\\n" "$u" "$home/.ssh"; continue; fi',
  '  for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do',
  '    if [ -f "$f" ] && [ -r "$f" ]; then printf "@@FILE %s %s\\n" "$u" "$f";',
  '      if cat "$f"; then printf "\\n@@END\\n"; else printf "\\n@@END\\n@@DENIED %s %s\\n" "$u" "$f"; fi',
  '    elif [ -e "$f" ]; then printf "@@DENIED %s %s\\n" "$u" "$f"; fi',
  '  done',
  'done',
  // Sans cette dernière ligne, la lecture s'est arrêtée en route : elle est partielle.
  'printf "@@DONE\\n"',
].join('\n')

const KEY_TYPES = new Set([
  'ssh-ed25519', 'ssh-rsa', 'ssh-dss',
  'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com',
])

/**
 * Découpe une ligne en mots séparés par des espaces, sauf entre guillemets
 * (les options comme `command="… …"` en contiennent).
 */
function tokens(line: string): { text: string; start: number }[] {
  const out: { text: string; start: number }[] = []
  let i = 0
  while (i < line.length) {
    while (i < line.length && /\s/.test(line[i])) i++
    if (i >= line.length) break
    const start = i
    let quoted = false
    while (i < line.length && (quoted || !/\s/.test(line[i]))) {
      if (line[i] === '\\' && quoted) i++
      else if (line[i] === '"') quoted = !quoted
      i++
    }
    out.push({ text: line.slice(start, i), start })
  }
  return out
}

/** Empreinte d'une clé publique encodée en base64, ou null si ce n'en est pas une du type annoncé. */
export function fingerprintOf(type: string, base64: string): string | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) return null
  const blob = Buffer.from(base64, 'base64')
  // Le blob commence par son propre type, préfixé de sa longueur sur 4 octets.
  if (blob.length < 4) return null
  const n = blob.readUInt32BE(0)
  if (n !== type.length || blob.subarray(4, 4 + n).toString('latin1') !== type) return null
  return 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')
}

/** Une ligne d'authorized_keys, ou null si ce n'est pas une clé reconnue. */
export function parseKeyLine(line: string): Omit<AuthorizedKey, 'account' | 'file' | 'line'> | null {
  const words = tokens(line)
  const at = words.findIndex((w) => KEY_TYPES.has(w.text))
  if (at < 0 || at + 1 >= words.length) return null
  const type = words[at].text
  const fingerprint = fingerprintOf(type, words[at + 1].text)
  if (!fingerprint) return null
  const after = words[at + 1].start + words[at + 1].text.length
  return {
    type,
    fingerprint,
    comment: line.slice(after).trim(),
    options: at > 0 ? line.slice(0, words[at].start).trim() : '',
  }
}

// ── Configuration de sshd ────────────────────────────────────────────────

/** Directives qui ouvrent une session autrement que par authorized_keys. */
const ACCESS_KEYWORDS = new Set([
  'passwordauthentication', 'kbdinteractiveauthentication', 'challengeresponseauthentication', 'usepam',
  'authorizedkeyscommand', 'authorizedkeysfile', 'trustedusercakeys', 'authorizedprincipalsfile',
  'authorizedprincipalscommand', 'permitemptypasswords', 'pubkeyauthentication', 'permitrootlogin',
])

const yes = (v: string | undefined) => (v === undefined ? undefined : v.toLowerCase() === 'yes')
const setting = (v: string | undefined) => (!v || v.toLowerCase() === 'none' ? null : v)

/** Motif d'Include de sshd (`*`, `?`) en expression régulière sur un chemin complet. */
function globToRegExp(pattern: string): RegExp {
  const body = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')
  return new RegExp(`^${body}$`)
}

/**
 * Lit les fichiers de sshd comme lui : la première valeur rencontrée l'emporte,
 * Include insère les fichiers à sa place (triés), et un bloc Match vaut
 * jusqu'à la fin du fichier qui le contient.
 */
export function readSshdFiles(files: Map<string, string>): { values: Map<string, string>; match: Set<string>; missing: string[] } {
  const values = new Map<string, string>()
  const match = new Set<string>()
  const missing: string[] = []
  const visit = (path: string, depth: number) => {
    const text = files.get(path)
    if (text === undefined || depth > 8) return
    let inMatch = false
    for (const raw of text.split('\n')) {
      const line = raw.replace(/#.*/, '').trim()
      if (!line) continue
      const m = /^(\S+)\s*(?:=\s*)?(.*)$/.exec(line)
      if (!m) continue
      const key = m[1].toLowerCase()
      const value = m[2].trim()
      if (key === 'match') { inMatch = true; continue }
      if (key === 'include') {
        for (const pattern of value.split(/\s+/)) {
          const full = pattern.startsWith('/') ? pattern : `/etc/ssh/${pattern}`
          // Seul /etc/ssh/sshd_config.d est lu par le script : ailleurs, on ne sait pas.
          if (!full.startsWith('/etc/ssh/sshd_config.d/')) { missing.push(full); continue }
          const re = globToRegExp(full)
          for (const f of [...files.keys()].filter((f) => re.test(f)).sort()) visit(f, depth + 1)
        }
        continue
      }
      if (!ACCESS_KEYWORDS.has(key)) continue
      if (inMatch) match.add(key)
      else if (!values.has(key)) values.set(key, value)
    }
  }
  visit('/etc/ssh/sshd_config', 0)
  return { values, match, missing }
}

/** Ce que sshd accepte, d'après `sshd -T` s'il a pu tourner, sinon d'après les fichiers. */
export function sshdPolicy(effective: string | null, files: Map<string, string>, denied: string[]): SshdPolicy {
  const fromFiles = readSshdFiles(files)
  const unreadable = [...denied, ...fromFiles.missing]
  const matchOverrides = [...fromFiles.match].sort()
  if (effective !== null) {
    const v = new Map<string, string>()
    for (const line of effective.split('\n')) {
      const m = /^(\S+)\s+(.*)$/.exec(line.trim())
      if (m && !v.has(m[1])) v.set(m[1].toLowerCase(), m[2].trim())
    }
    const kbd = yes(v.get('kbdinteractiveauthentication'))
    return {
      source: 'effective',
      passwordAuth: yes(v.get('passwordauthentication')) ?? null,
      kbdInteractive: kbd === undefined ? null : kbd && !!yes(v.get('usepam')),
      keysCommand: setting(v.get('authorizedkeyscommand')),
      trustedCAKeys: setting(v.get('trustedusercakeys')),
      keysFiles: (v.get('authorizedkeysfile') ?? '').split(/\s+/).filter(Boolean),
      matchOverrides,
      // sshd -T a lu toute la configuration : les fichiers illisibles pour le script ne manquent pas.
      unreadable: [],
    }
  }
  if (!files.has('/etc/ssh/sshd_config')) {
    return { source: 'none', passwordAuth: null, kbdInteractive: null, keysCommand: null, trustedCAKeys: null, keysFiles: [], matchOverrides, unreadable: unreadable.length ? unreadable : ['/etc/ssh/sshd_config'] }
  }
  const f = fromFiles.values
  // Valeurs par défaut d'OpenSSH quand rien n'est écrit.
  const kbd = yes(f.get('kbdinteractiveauthentication') ?? f.get('challengeresponseauthentication')) ?? true
  const pam = yes(f.get('usepam')) ?? false
  return {
    source: 'files',
    passwordAuth: yes(f.get('passwordauthentication')) ?? true,
    kbdInteractive: kbd && pam,
    keysCommand: setting(f.get('authorizedkeyscommand')),
    trustedCAKeys: setting(f.get('trustedusercakeys')),
    keysFiles: (f.get('authorizedkeysfile') ?? '.ssh/authorized_keys .ssh/authorized_keys2').split(/\s+/).filter(Boolean),
    matchOverrides,
    unreadable,
  }
}

/** Sources de comptes de nsswitch autres que les fichiers locaux, ou null. */
function directorySources(line: string): string | null {
  const sources = line.replace(/^\s*passwd:\s*/, '').replace(/\[[^\]]*\]/g, ' ').split(/\s+/).filter(Boolean)
  const remote = sources.filter((x) => !['files', 'compat', 'systemd', 'db', 'altfiles'].includes(x))
  return remote.length ? remote.join(', ') : null
}

/**
 * Identité d'une machine, telle qu'elle la donne elle-même : son nom et ses clés
 * d'hôte, plus son machine-id s'il existe. Pas l'adresse : derrière une même IP
 * ou un même bastion, il peut y avoir plusieurs machines. null s'il manque de
 * quoi l'établir ; l'entrée n'est alors réunie à aucune autre.
 */
export function machineIdentity(machineId: string, hostname: string, hostKeys: string[]): string | null {
  if (!hostname || (!machineId && !hostKeys.length)) return null
  return [machineId, hostname, ...[...hostKeys].sort()].join('|')
}

/** Lit la sortie de SCAN_SCRIPT. */
export function parseScan(output: string, truncated = false): AccessScan {
  const keys: AuthorizedKey[] = []
  const unreadable: AccessScan['unreadable'] = []
  const invalid: AccessScan['invalid'] = []
  const accounts: string[] = []
  const confFiles = new Map<string, string>()
  const confDenied: string[] = []
  let user = ''
  let uid: number | null = null
  let effective: string | null = null
  let directory: string | null = null
  let passwords: string[] | null = null
  let machineId = ''
  let hostname = ''
  const hostKeys: string[] = []
  let finished = false
  // Bloc en cours : un fichier de clés, un fichier de configuration ou la sortie de sshd -T.
  let block: { kind: 'keys'; account: string; path: string; line: number } | { kind: 'text'; target: 'conf' | 'sshdt'; path: string; lines: string[] } | null = null
  let cut = truncated

  for (const raw of output.split('\n')) {
    const line = raw.replace(/\r$/, '')
    if (block) {
      if (line === '@@END') {
        if (block.kind === 'text') {
          const text = block.lines.join('\n')
          if (block.target === 'conf') confFiles.set(block.path, text)
          else effective = text
        }
        block = null
        continue
      }
      if (block.kind === 'text') { block.lines.push(line); continue }
      block.line++
      const text = line.trim()
      if (!text || text.startsWith('#')) continue
      const key = parseKeyLine(text)
      if (key) keys.push({ account: block.account, file: block.path, line: block.line, ...key })
      else invalid.push({ account: block.account, file: block.path, line: block.line })
      continue
    }
    const m = /^@@(\w+) ?(.*)$/.exec(line)
    if (!m) continue
    const [, tag, rest] = m
    const sp = rest.indexOf(' ')
    const first = sp < 0 ? rest : rest.slice(0, sp)
    const second = sp < 0 ? '' : rest.slice(sp + 1)
    switch (tag) {
      case 'WHO': user = first; uid = /^\d+$/.test(second) ? Number(second) : null; break
      case 'SSHDT': block = { kind: 'text', target: 'sshdt', path: '', lines: [] }; break
      case 'CONF': block = { kind: 'text', target: 'conf', path: rest, lines: [] }; break
      case 'CONFDENIED': confDenied.push(rest); break
      case 'NSS': directory = directorySources(rest); break
      case 'SHADOW': passwords = []; break
      case 'PW': passwords?.push(rest); break
      case 'ACCT': accounts.push(rest); break
      case 'MACHINEID': machineId = rest.trim(); break
      case 'HOSTNAME': hostname = rest.trim(); break
      case 'HOSTKEY': {
        const [type, blob] = rest.trim().split(/\s+/)
        const fp = type && blob ? fingerprintOf(type, blob) : null
        if (fp) hostKeys.push(fp)
        break
      }
      case 'DONE': finished = true; break
      case 'FILE': block = { kind: 'keys', account: first, path: second, line: 0 }; break
      case 'DENIED':
      case 'NOACCESS': unreadable.push({ account: first, path: second }); break
    }
  }
  // Un bloc ouvert sans `@@END`, ou pas de `@@DONE` : la sortie s'est arrêtée en route.
  if (block || !finished) cut = true
  // Coupée au milieu d'un fichier, sa dernière ligne peut être une clé tronquée
  // qui se lit encore comme une autre clé : elle compte comme ligne illisible.
  if (block?.kind === 'keys' && block.line > 0) {
    const { account, path, line } = block
    const i = keys.findIndex((k) => k.account === account && k.file === path && k.line === line)
    if (i >= 0) {
      keys.splice(i, 1)
      invalid.push({ account, file: path, line })
    }
  }

  return {
    user, uid, keys, unreadable, invalid,
    sshd: sshdPolicy(effective, confFiles, confDenied),
    accounts, directory, passwords,
    machine: machineIdentity(machineId, hostname, hostKeys),
    hostKeys,
    truncated: cut,
  }
}
