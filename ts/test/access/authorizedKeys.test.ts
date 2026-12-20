import { describe, it, expect } from 'vitest'
import { fingerprintOf, machineIdentity, parseKeyLine, parseScan, readSshdFiles } from '../../src/access/authorizedKeys'
import { blindSpotsOf, groupByMachine, sharedHostKeys } from '../../src/access/access'

// Clés générées pour ces tests ; empreintes relevées avec `ssh-keygen -lf`.
const ED = 'AAAAC3NzaC1lZDI1NTE5AAAAIDD85mwhH1ClWYbGu2zTPjassRNvQTE647mV96I5Xmqj'
const ED_FP = 'SHA256:1oBa9XzaUyl7akXSda151yu6V0VCR9kembCo8apg0lA'
const RSA = 'AAAAB3NzaC1yc2EAAAADAQABAAABAQDddlCSuRY0/IGzzN6nG0rr+0vw//kNLmy5gCffP/moK/7AYTg6ERU1yWiw/DDmjFGKTpyDsg9LSFCHzO+TkvIgeHcHfPCQKRfk2KmeRlI7QwWrM0D+dxffkG7EGCzjIh2bXHSZW7UHUctrU0gzF5lOuPrm2jRiKR8PCoKXzZDkECa36JHK+VF8zJGd7hqgT6jlC7Nr63EJFuCcPJCPiYO1mOjut0rHohkh7Vkko3VacQuZuzLw2o/Ve5cdb9DvfS942qGxD6AuYldK2i347MYyauKoTIFuYqkjUrzkUiNC/ydfKeagL9xypZXY5oIAQ/u0M78WuC3sQ7C/Dpe7+xM9'
const RSA_FP = 'SHA256:2GE8iTCCdFUrJ9fS1uJhEROdjwU8EJGVpzQzBt4Du+s'

describe('fingerprintOf', () => {
  it('donne la même empreinte que ssh-keygen', () => {
    expect(fingerprintOf('ssh-ed25519', ED)).toBe(ED_FP)
    expect(fingerprintOf('ssh-rsa', RSA)).toBe(RSA_FP)
  })

  it("refuse un blob d'un autre type que celui annoncé", () => {
    expect(fingerprintOf('ssh-rsa', ED)).toBeNull()
  })

  it("refuse ce qui n'est pas du base64", () => {
    expect(fingerprintOf('ssh-ed25519', 'pas-une-cle')).toBeNull()
  })
})

describe('parseKeyLine', () => {
  it('lit type, empreinte et commentaire', () => {
    expect(parseKeyLine(`ssh-ed25519 ${ED} marie@portable`)).toEqual({
      type: 'ssh-ed25519', fingerprint: ED_FP, comment: 'marie@portable', options: '',
    })
  })

  it('garde les options, guillemets et espaces compris', () => {
    const k = parseKeyLine(`from="10.0.0.0/8",command="/usr/bin/sauvegarde --jour lundi" ssh-rsa ${RSA} sauvegarde nocturne`)
    expect(k?.options).toBe('from="10.0.0.0/8",command="/usr/bin/sauvegarde --jour lundi"')
    expect(k?.fingerprint).toBe(RSA_FP)
    expect(k?.comment).toBe('sauvegarde nocturne')
  })

  it('accepte une clé sans commentaire', () => {
    expect(parseKeyLine(`ssh-ed25519 ${ED}`)?.comment).toBe('')
  })

  it("rend null pour une ligne qui n'est pas une clé", () => {
    expect(parseKeyLine('ceci n\'est pas une clé')).toBeNull()
  })
})

describe('parseScan', () => {
  const output = [
    '@@WHO root 0',
    '@@CONF /etc/ssh/sshd_config',
    'Include /etc/ssh/sshd_config.d/*.conf',
    'AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/cles/%u',
    '@@END',
    '@@FILE root /root/.ssh/authorized_keys',
    `ssh-ed25519 ${ED} marie@portable`,
    '',
    '# ancien accès, à vérifier',
    `ssh-rsa ${RSA} ancien-stagiaire`,
    'ligne abîmée',
    '',
    '@@END',
    '@@FILE deploy /home/deploy/.ssh/authorized_keys',
    `restrict ssh-ed25519 ${ED} marie@portable`,
    '',
    '@@END',
    '@@DENIED postgres /var/lib/postgresql/.ssh/authorized_keys',
    '@@NOACCESS backup /home/backup',
    '@@DONE',
  ].join('\n')

  it('relève chaque clé avec son compte, son fichier et sa ligne', () => {
    const s = parseScan(output)
    expect(s.user).toBe('root')
    expect(s.uid).toBe(0)
    expect(s.keys.map((k) => [k.account, k.line, k.fingerprint])).toEqual([
      ['root', 1, ED_FP],
      ['root', 4, RSA_FP],
      ['deploy', 1, ED_FP],
    ])
    expect(s.keys[2].options).toBe('restrict')
  })

  it("signale ce qu'il n'a pas pu lire et les lignes invalides", () => {
    const s = parseScan(output)
    expect(s.unreadable).toEqual([
      { account: 'postgres', path: '/var/lib/postgresql/.ssh/authorized_keys' },
      { account: 'backup', path: '/home/backup' },
    ])
    expect(s.invalid).toEqual([{ account: 'root', file: '/root/.ssh/authorized_keys', line: 5 }])
  })

  it('signale un emplacement de clés hors des défauts', () => {
    expect(blindSpotsOf(parseScan(output))).toContainEqual({ kind: 'keysFile', paths: ['/etc/ssh/cles/%u'] })
  })

  it('marque incomplet un fichier coupé avant sa fin', () => {
    expect(parseScan('@@WHO marie 1000\n@@FILE marie /home/marie/.ssh/authorized_keys\n' + `ssh-ed25519 ${ED} x`).truncated).toBe(true)
  })
})

describe('configuration de sshd', () => {
  const conf = (main: string, extra: Record<string, string> = {}) =>
    new Map([['/etc/ssh/sshd_config', main], ...Object.entries(extra)])

  it('garde la première valeur, Include compris, dans l’ordre des fichiers', () => {
    const { values } = readSshdFiles(conf(
      'Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n',
      { '/etc/ssh/sshd_config.d/50-cloud.conf': 'PasswordAuthentication no', '/etc/ssh/sshd_config.d/10-a.conf': 'TrustedUserCAKeys /etc/ssh/ca.pub' },
    ))
    expect(values.get('passwordauthentication')).toBe('no')
    expect(values.get('trustedusercakeys')).toBe('/etc/ssh/ca.pub')
  })

  it('met de côté ce qui est redéfini dans un bloc Match', () => {
    const r = readSshdFiles(conf('PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n'))
    expect(r.values.get('passwordauthentication')).toBe('no')
    expect([...r.match]).toEqual(['passwordauthentication'])
  })

  it('applique les défauts d’OpenSSH : mot de passe accepté si rien n’est écrit', () => {
    const s = parseScan('@@WHO marie 1000\n@@CONF /etc/ssh/sshd_config\nPort 22\n@@END\n@@ACCT marie')
    expect(s.sshd.passwordAuth).toBe(true)
    // /etc/shadow illisible : on ne sait pas quel compte a un mot de passe.
    expect(blindSpotsOf(s)).toContainEqual({ kind: 'password', accounts: null })
  })

  it('n’alarme pas sur les mots de passe quand aucun compte n’en a', () => {
    const s = parseScan('@@WHO root 0\n@@CONF /etc/ssh/sshd_config\nPort 22\n@@END\n@@SHADOW\n@@ACCT root')
    expect(s.passwords).toEqual([])
    expect(blindSpotsOf(s).map((b) => b.kind)).not.toContain('password')
  })

  it('préfère sshd -T quand root a pu le lancer', () => {
    const s = parseScan([
      '@@WHO root 0', '@@SSHDT',
      'passwordauthentication no', 'kbdinteractiveauthentication yes', 'usepam yes',
      'authorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys', 'trustedusercakeys none',
      'authorizedkeysfile .ssh/authorized_keys', '@@END',
      '@@SHADOW', '@@PW marie', '@@DONE',
    ].join('\n'))
    expect(s.sshd.source).toBe('effective')
    expect(s.sshd.kbdInteractive).toBe(true)
    expect(blindSpotsOf(s)).toEqual([
      { kind: 'password', accounts: ['marie'] },
      { kind: 'keysCommand', command: '/usr/bin/sss_ssh_authorizedkeys' },
    ])
  })

  it('dit quand la configuration est illisible, au lieu de conclure', () => {
    const s = parseScan('@@WHO marie 1000\n@@CONFDENIED /etc/ssh/sshd_config')
    expect(s.sshd.source).toBe('none')
    expect(blindSpotsOf(s)[0]).toEqual({ kind: 'sshdUnreadable', files: ['/etc/ssh/sshd_config'] })
  })

  it('repère les comptes venus d’un annuaire', () => {
    expect(parseScan('@@WHO marie 1000\n@@NSS passwd:         files sss systemd').directory).toBe('sss')
    expect(parseScan('@@WHO marie 1000\n@@NSS passwd: files systemd').directory).toBeNull()
  })

  it('traite un Include hors de sshd_config.d comme non lu', () => {
    const s = parseScan('@@WHO marie 1000\n@@CONF /etc/ssh/sshd_config\nInclude /opt/ssh/extra.conf\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n@@END\n@@SHADOW\n@@DONE')
    expect(blindSpotsOf(s)).toEqual([{ kind: 'sshdUnreadable', files: ['/opt/ssh/extra.conf'] }])
  })
})

describe('lecture interrompue', () => {
  it('sans la ligne de fin, la lecture est partielle même entre deux fichiers', () => {
    const s = parseScan(`@@WHO root 0\n@@FILE root /root/.ssh/authorized_keys\nssh-ed25519 ${ED} x\n@@END`)
    expect(s.truncated).toBe(true)
    expect(blindSpotsOf(s)).toContainEqual({ kind: 'truncated' })
  })

  it('ne prend pas la dernière ligne coupée pour une clé', () => {
    // La sortie s'arrête au milieu de la 2e clé : le début du base64 se lit encore comme une clé RSA.
    const cut = RSA.slice(0, 200)
    const s = parseScan(`@@WHO tester 1000\n@@FILE gros /home/gros/.ssh/authorized_keys\nssh-rsa ${RSA} x\nssh-rsa ${cut}`, true)
    expect(s.keys.map((k) => k.fingerprint)).toEqual([RSA_FP])
    // Elle n'est pas perdue en silence : elle compte comme ligne illisible.
    expect(s.invalid).toEqual([{ account: 'gros', file: '/home/gros/.ssh/authorized_keys', line: 2 }])
  })

  it('un fichier dont la lecture échoue est compté comme illisible', () => {
    const s = parseScan('@@WHO root 0\n@@FILE deploy /home/deploy/.ssh/authorized_keys\n\n@@END\n@@DENIED deploy /home/deploy/.ssh/authorized_keys\n@@DONE')
    expect(s.unreadable).toEqual([{ account: 'deploy', path: '/home/deploy/.ssh/authorized_keys' }])
    expect(s.truncated).toBe(false)
  })
})

describe('regroupement par machine', () => {
  const scan = (who: string, machine: string | null, lines: string[]) =>
    ({ ...parseScan([`@@WHO ${who} ${who === 'root' ? 0 : 1000}`, ...lines, '@@DONE'].join('\n')), machine })
  const keyFile = (account: string, key: string) => [`@@FILE ${account} /home/${account}/.ssh/authorized_keys`, key, '@@END']

  it("identifie une machine par ce qu'elle dit d'elle-même, pas par son adresse", () => {
    expect(machineIdentity('', 'web1', [])).toBeNull()
    expect(machineIdentity('abc', '', ['SHA256:x'])).toBeNull()
    expect(machineIdentity('', 'web1', ['SHA256:b', 'SHA256:a'])).toBe(machineIdentity('', 'web1', ['SHA256:a', 'SHA256:b']))
    // Même image clonée (mêmes clés d'hôte), noms différents : deux machines.
    expect(machineIdentity('', 'web1', ['SHA256:a'])).not.toBe(machineIdentity('', 'web2', ['SHA256:a']))
  })

  it('réunit les clés vues par deux entrées de la même machine, sans en perdre', () => {
    const [m] = groupByMachine([
      { serverId: 'app', scan: scan('deploy', 'M', keyFile('deploy', `ssh-rsa ${RSA} ancien`)) },
      { serverId: 'adm', scan: scan('marie', 'M', keyFile('marie', `ssh-ed25519 ${ED} marie`)) },
    ])
    expect(m.keys.map((k) => [k.account, k.fingerprint, k.serverId]).sort()).toEqual([
      ['deploy', RSA_FP, 'app'],
      ['marie', ED_FP, 'adm'],
    ])
  })

  it('ne compte pas deux fois une clé vue par les deux entrées', () => {
    const lines = keyFile('deploy', `ssh-rsa ${RSA} ancien`)
    const [m] = groupByMachine([
      { serverId: 'a', scan: scan('root', 'M', lines) },
      { serverId: 'b', scan: scan('deploy', 'M', lines) },
    ])
    expect(m.keys).toHaveLength(1)
  })

  it('garde séparées deux machines derrière la même adresse', () => {
    expect(groupByMachine([
      { serverId: 'a', scan: scan('root', 'M1', []) },
      { serverId: 'b', scan: scan('root', 'M2', []) },
    ])).toHaveLength(2)
  })

  it("ne réunit jamais une entrée dont l'identité est inconnue", () => {
    expect(groupByMachine([
      { serverId: 'a', scan: scan('root', null, []) },
      { serverId: 'b', scan: scan('root', null, []) },
    ])).toHaveLength(2)
  })

  it("ne signale plus un compte qu'une autre entrée a pu lire", () => {
    const tester = scan('tester', 'M', ['@@ACCT tester', '@@ACCT deploy', '@@ACCT root', '@@NOACCESS deploy /home/deploy', '@@NOACCESS root /root', ...keyFile('tester', `ssh-ed25519 ${ED} m`)])
    const deploy = scan('deploy', 'M', ['@@ACCT tester', '@@ACCT deploy', '@@ACCT root', '@@NOACCESS tester /home/tester', '@@NOACCESS root /root', ...keyFile('deploy', `ssh-rsa ${RSA} a`)])
    const [m] = groupByMachine([{ serverId: 't', scan: tester }, { serverId: 'd', scan: deploy }])
    expect(m.blind.find((b) => b.kind === 'unreadableAccounts')).toEqual({ kind: 'unreadableAccounts', accounts: ['root'] })
  })

  it('repère deux machines qui présentent la même clé d’hôte', () => {
    const hk = ['@@HOSTNAME x', '@@HOSTKEY ssh-ed25519 ' + ED]
    const a = { ...scan('root', 'A', hk) }
    const b = { ...scan('root', 'B', hk) }
    const c = { ...scan('root', 'C', ['@@HOSTKEY ssh-rsa ' + RSA]) }
    expect(sharedHostKeys(groupByMachine([{ serverId: 'a', scan: a }, { serverId: 'b', scan: b }, { serverId: 'c', scan: c }])))
      .toEqual([{ fingerprint: ED_FP, machineIds: ['A', 'B'] }])
    // Deux entrées sans identité : peut-être la même machine, donc pas de constat.
    expect(sharedHostKeys(groupByMachine([{ serverId: 'a', scan: { ...a, machine: null } }, { serverId: 'b', scan: { ...b, machine: null } }]))).toEqual([])
  })

  it('prend la couverture de la meilleure lecture', () => {
    const full = scan('root', 'M', ['@@SSHDT', 'passwordauthentication no', 'kbdinteractiveauthentication no', 'authorizedkeysfile .ssh/authorized_keys', '@@END', '@@SHADOW'])
    const partial = scan('deploy', 'M', ['@@NOACCESS root /root'])
    expect(groupByMachine([{ serverId: 'p', scan: partial }, { serverId: 'f', scan: full }])[0]).toMatchObject({ serverIds: ['f', 'p'], blind: [] })
  })
})
