import type { OpenSession } from './access'

// Sessions SSH ouvertes sur un serveur, en lecture seule.
//
// Lu dans /proc plutôt qu'avec ps ou who : ps manque sur les images minimales,
// et who ne voit que les sessions avec terminal (ni scp, ni sftp, ni commande
// à distance). Chaque session a un processus sshd à son nom, dont le titre est
// `sshd: compte@pts/0` (ou `sshd-session:` depuis OpenSSH 9.8) ; l'adresse
// d'origine se lit dans SSH_CONNECTION, chez ses processus enfants. Sans root,
// on ne lit l'environnement que de ses propres processus : l'adresse des
// autres comptes reste alors inconnue, et c'est dit.
//
// Rien ne relie une session à la clé qui l'a ouverte : sshd ne le note que
// dans ses journaux. La liste est celle des sessions des comptes concernés.

export const SESSIONS_COMMAND = 'sh -s'

// Partout, 2>/dev/null avant la redirection d'entrée : dash ouvre les redirections
// dans l'ordre, et un processus disparu entre-temps afficherait une erreur.
export const SESSIONS_SCRIPT = [
  'read -r up _ 2>/dev/null < /proc/uptime || { echo "@@NOPROC"; exit 0; }',
  'echo "@@UPTIME $up"',
  'echo "@@HZ $(getconf CLK_TCK 2>/dev/null || echo 100)"',
  // La session d'Argus elle-même : le premier sshd parmi les ancêtres de ce script.
  'p=$$; while [ "$p" -gt 1 ] 2>/dev/null; do',
  '  read -r s 2>/dev/null < "/proc/$p/stat" || break',
  '  c=${s#*(}; c=${c%%)*}',
  '  case "$c" in sshd|sshd-session) echo "@@SELF $p"; break;; esac',
  '  s=${s##*) }; set -- $s; p=$2',
  'done',
  'sess=" "',
  'for d in /proc/[0-9]*; do',
  '  read -r s 2>/dev/null < "$d/stat" || continue',
  '  c=${s#*(}; c=${c%%)*}',
  '  case "$c" in sshd|sshd-session) ;; *) continue;; esac',
  '  t=$(tr "\\0" " " 2>/dev/null < "$d/cmdline")',
  '  case "$t" in *@*) ;; *) continue;; esac',
  '  s=${s##*) }; set -- $s; shift 19',
  '  echo "@@S ${d#/proc/} $1 $t"',
  '  sess="$sess${d#/proc/} "',
  'done',
  '[ "$sess" = " " ] && exit 0',
  'for d in /proc/[0-9]*; do',
  '  read -r s 2>/dev/null < "$d/stat" || continue',
  '  s=${s##*) }; set -- $s',
  '  case "$sess" in *" $2 "*) ;; *) continue;; esac',
  '  c=$(tr "\\0" "\\n" 2>/dev/null < "$d/environ" | grep "^SSH_CONNECTION=" | head -n 1)',
  '  [ -n "$c" ] && echo "@@C $2 ${c#SSH_CONNECTION=}"',
  'done',
].join('\n') + '\n'

export type SessionsRead = { ok: true; sessions: OpenSession[] } | { ok: false; reason: 'noproc' | 'unexpected' }

/**
 * `@@S pid début titre` : début en tops d'horloge depuis le démarrage,
 * converti en secondes écoulées avec @@UPTIME et @@HZ.
 */
export function parseSessions(stdout: string): SessionsRead {
  if (stdout.includes('@@NOPROC')) return { ok: false, reason: 'noproc' }
  const up = /^@@UPTIME ([\d.]+)$/m.exec(stdout)
  if (!up) return { ok: false, reason: 'unexpected' }
  const uptime = Number(up[1])
  const hz = Number(/^@@HZ (\d+)$/m.exec(stdout)?.[1] ?? 100) || 100
  const self = /^@@SELF (\d+)$/m.exec(stdout)?.[1]
  const from = new Map<string, string>()
  for (const m of stdout.matchAll(/^@@C (\d+) (\S+) \S+ \S+ \S+$/gm)) if (!from.has(m[1])) from.set(m[1], m[2])
  const sessions: OpenSession[] = []
  for (const m of stdout.matchAll(/^@@S (\d+) (\d+) (.*)$/gm)) {
    const [, pid, start, title] = m
    // `sshd: compte@pts/0`, `sshd-session: compte@notty` ; les processus [priv] n'ont pas de @.
    const t = /^sshd(?:-session)?:\s+([^@\s]+)@(\S+)/.exec(title.trim())
    if (!t || pid === self) continue
    sessions.push({
      pid: Number(pid),
      account: t[1],
      tty: t[2] === 'notty' ? null : t[2],
      seconds: Math.max(0, Math.round(uptime - Number(start) / hz)),
      from: from.get(pid) ?? null,
    })
  }
  return { ok: true, sessions }
}
