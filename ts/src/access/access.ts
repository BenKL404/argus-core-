// Inventaire des accès : types partagés entre le processus principal
// (services/authorizedKeys.ts) et le renderer.

export interface AuthorizedKey {
  /** Compte du serveur dans lequel la clé ouvre une session. */
  account: string
  file: string
  /** Numéro de ligne dans le fichier, à partir de 1. */
  line: number
  type: string
  /** Format de `ssh-keygen -l` : `SHA256:` suivi du condensat en base64, sans `=`. */
  fingerprint: string
  /** Commentaire de la clé, souvent `personne@machine` : le seul indice du propriétaire. */
  comment: string
  /** Options en tête de ligne (`from=…`, `command=…`, `restrict`…), telles qu'écrites. */
  options: string
}

/**
 * Ce que sshd accepte en plus des fichiers authorized_keys. `null` : pas pu le
 * savoir (configuration illisible), à traiter comme « peut-être ».
 */
export interface SshdPolicy {
  /** effective : `sshd -T` (root seulement) ; files : lecture des fichiers ; none : illisible. */
  source: 'effective' | 'files' | 'none'
  passwordAuth: boolean | null
  /** Clavier interactif par PAM : en pratique, un mot de passe aussi. */
  kbdInteractive: boolean | null
  /** AuthorizedKeysCommand : les clés viennent d'un programme, pas d'un fichier. */
  keysCommand: string | null
  /** TrustedUserCAKeys : tout certificat signé par ces autorités ouvre une session. */
  trustedCAKeys: string | null
  /** Emplacements AuthorizedKeysFile, tels que sshd les déclare. */
  keysFiles: string[]
  /** Réglages d'accès redéfinis dans des blocs Match (par utilisateur, adresse…). */
  matchOverrides: string[]
  /** Fichiers de configuration présents mais illisibles, ou inclus hors de /etc/ssh/sshd_config.d. */
  unreadable: string[]
}

export interface AccessScan {
  /** Compte de connexion et son uid : root voit tout, un autre compte surtout le sien. */
  user: string
  uid: number | null
  keys: AuthorizedKey[]
  /** Fichiers ou dossiers présents mais illisibles pour le compte de connexion. */
  unreadable: { account: string; path: string }[]
  /** Lignes qui ne sont pas des clés reconnues (ni vides ni commentaires). */
  invalid: { account: string; file: string; line: number }[]
  sshd: SshdPolicy
  /** Comptes énumérés (getent passwd, sinon /etc/passwd). */
  accounts: string[]
  /** Sources de comptes autres que les fichiers locaux (ldap, sss…) : comptes peut-être non énumérés. */
  directory: string | null
  /** Comptes qui ont un mot de passe utilisable ; null si /etc/shadow est illisible. */
  passwords: string[] | null
  /** Identité de la machine (nom d'hôte, clés d'hôte, machine-id), null si elle n'a pas pu être établie. */
  machine: string | null
  /** Empreintes des clés d'hôte de sshd, lues dans /etc/ssh. */
  hostKeys: string[]
  /** La lecture ne s'est pas terminée (sortie coupée, script interrompu) : l'inventaire de ce serveur est incomplet. */
  truncated: boolean
  /** Empreinte de la clé avec laquelle Argus s'est connecté, si c'en est une. */
  loginKey?: string | null
}

export type AccessScanResult = { success: true; scan: AccessScan } | { success: false; error: string }

/** Une session SSH ouverte sur un serveur, telle que /proc la montre. */
export interface OpenSession {
  /** Processus sshd de la session : c'est lui qu'on termine pour la fermer. */
  pid: number
  account: string
  /** Terminal (pts/0), ou null pour une session sans terminal (scp, sftp, commande). */
  tty: string | null
  /** Ouverte depuis, en secondes. */
  seconds: number
  /** Adresse d'origine ; null si elle n'a pas pu être lue (sans root, chez un autre compte). */
  from: string | null
}

export type SessionsResult = { success: true; sessions: OpenSession[] } | { success: false; error: string }

/** Révocation dans un fichier : lignes retirées, et copie laissée à côté. */
export type RevokeResult = { success: true; removed: number; backup: string } | { success: false; error: string }

/** Emplacements par défaut d'authorized_keys, lus par l'inventaire. */
export const DEFAULT_KEYS_FILES = new Set([
  '.ssh/authorized_keys', '.ssh/authorized_keys2',
  '%h/.ssh/authorized_keys', '%h/.ssh/authorized_keys2',
])

/** Directives de sshd avec leur casse d'origine, pour l'affichage. */
export const SSHD_KEYWORDS: Record<string, string> = {
  passwordauthentication: 'PasswordAuthentication',
  kbdinteractiveauthentication: 'KbdInteractiveAuthentication',
  challengeresponseauthentication: 'ChallengeResponseAuthentication',
  usepam: 'UsePAM',
  authorizedkeyscommand: 'AuthorizedKeysCommand',
  authorizedkeysfile: 'AuthorizedKeysFile',
  trustedusercakeys: 'TrustedUserCAKeys',
  authorizedprincipalsfile: 'AuthorizedPrincipalsFile',
  authorizedprincipalscommand: 'AuthorizedPrincipalsCommand',
  permitemptypasswords: 'PermitEmptyPasswords',
  pubkeyauthentication: 'PubkeyAuthentication',
  permitrootlogin: 'PermitRootLogin',
}

/**
 * Une façon d'ouvrir une session que l'inventaire des clés ne montre pas.
 * C'est ce qui empêche un serveur à « 0 clé » de passer pour fermé.
 */
export type BlindSpot =
  | { kind: 'sshdUnreadable'; files: string[] }
  | { kind: 'password'; accounts: string[] | null }
  | { kind: 'certificates'; ca: string }
  | { kind: 'keysCommand'; command: string }
  | { kind: 'keysFile'; paths: string[] }
  | { kind: 'match'; keywords: string[] }
  | { kind: 'unreadableAccounts'; accounts: string[] }
  | { kind: 'directory'; sources: string }
  | { kind: 'truncated' }

export function blindSpotsOf(scan: AccessScan): BlindSpot[] {
  const out: BlindSpot[] = []
  const p = scan.sshd
  if (p.source === 'none' || p.unreadable.length) out.push({ kind: 'sshdUnreadable', files: p.unreadable })
  if (p.source !== 'none') {
    // Mot de passe possible (ou inconnu) : n'est un angle mort que si un compte en a un, ou si on ne peut pas le savoir.
    const maybePassword = p.passwordAuth !== false || p.kbdInteractive !== false
    if (maybePassword && (scan.passwords === null || scan.passwords.length > 0)) {
      out.push({ kind: 'password', accounts: scan.passwords })
    }
    if (p.trustedCAKeys) out.push({ kind: 'certificates', ca: p.trustedCAKeys })
    if (p.keysCommand) out.push({ kind: 'keysCommand', command: p.keysCommand })
    const extra = p.keysFiles.filter((f) => !DEFAULT_KEYS_FILES.has(f))
    if (extra.length) out.push({ kind: 'keysFile', paths: extra })
    if (p.matchOverrides.length) out.push({ kind: 'match', keywords: p.matchOverrides })
  }
  if (scan.unreadable.length) out.push({ kind: 'unreadableAccounts', accounts: [...new Set(scan.unreadable.map((u) => u.account))] })
  if (scan.directory) out.push({ kind: 'directory', sources: scan.directory })
  if (scan.truncated) out.push({ kind: 'truncated' })
  return out
}

/** Une machine du parc, réunissant les entrées de l'inventaire qui y mènent. */
export interface Machine {
  id: string
  /** Entrées de l'inventaire, la lecture la plus complète d'abord. */
  serverIds: string[]
  /** Union des clés vues par chaque entrée : une lecture n'en efface jamais une autre. */
  keys: (AuthorizedKey & { serverId: string })[]
  /** Angles morts de la meilleure lecture : ce qu'aucune entrée n'a pu voir mieux. */
  blind: BlindSpot[]
  hostKeys: string[]
}

/**
 * Regroupe les lectures par machine. Les entrées sans identité restent seules :
 * mieux vaut compter une machine deux fois que perdre une clé dans une fusion.
 */
export function groupByMachine(scans: { serverId: string; scan: AccessScan }[]): Machine[] {
  const byId = new Map<string, { serverId: string; scan: AccessScan; blind: BlindSpot[] }[]>()
  for (const s of scans) {
    const id = s.scan.machine ?? `entry:${s.serverId}`
    const list = byId.get(id) ?? []
    list.push({ ...s, blind: blindSpotsOf(s.scan) })
    byId.set(id, list)
  }
  const machines: Machine[] = []
  for (const [id, list] of byId) {
    list.sort((a, b) => a.blind.length - b.blind.length || (a.scan.uid === 0 ? -1 : 0) - (b.scan.uid === 0 ? -1 : 0))
    const seen = new Set<string>()
    const keys: Machine['keys'] = []
    for (const { serverId, scan } of list) {
      for (const k of scan.keys) {
        const at = `${k.fingerprint}|${k.account}|${k.file}|${k.line}`
        if (seen.has(at)) continue
        seen.add(at)
        keys.push({ ...k, serverId })
      }
    }
    // Un compte illisible pour la meilleure lecture a pu être lu par une autre entrée
    // (le compte applicatif lit son propre dossier) : il n'est plus un angle mort.
    const read = new Set<string>()
    for (const { scan } of list) {
      const denied = new Set(scan.unreadable.map((u) => u.account))
      for (const a of scan.accounts) if (!denied.has(a)) read.add(a)
    }
    const blind = list[0].blind.flatMap((b): BlindSpot[] => {
      if (b.kind !== 'unreadableAccounts') return [b]
      const accounts = b.accounts.filter((a) => !read.has(a))
      return accounts.length ? [{ kind: 'unreadableAccounts', accounts }] : []
    })
    const hostKeys = [...new Set(list.flatMap((x) => x.scan.hostKeys))]
    machines.push({ id, serverIds: list.map((x) => x.serverId), keys, blind, hostKeys })
  }
  return machines
}

/**
 * Machines distinctes qui présentent la même clé d'hôte : en général une image
 * clonée sans régénérer ses clés. L'une peut se faire passer pour l'autre, et
 * la mémorisation des clés d'hôte ne le verra jamais. Seules les machines dont
 * l'identité est établie comptent, pour ne pas prendre deux entrées d'une même
 * machine pour deux machines.
 */
export function sharedHostKeys(machines: Machine[]): { fingerprint: string; machineIds: string[] }[] {
  const byKey = new Map<string, Set<string>>()
  for (const m of machines) {
    if (m.id.startsWith('entry:')) continue
    for (const k of m.hostKeys) {
      const set = byKey.get(k) ?? new Set<string>()
      set.add(m.id)
      byKey.set(k, set)
    }
  }
  return [...byKey].filter(([, ids]) => ids.size > 1).map(([fingerprint, ids]) => ({ fingerprint, machineIds: [...ids] }))
}
