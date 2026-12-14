/** Where the docs live: `docs/` of the repository. */
const REPOSITORY = 'https://github.com/pmharquet/hinoko'

/** A page of the docs, `docs/<page>.md`. */
export type DocsPage = 'configuration' | 'development' | 'oidc' | 'production' | 'vpn'

/**
 * The parts of the docs the UI links to: a page, and the heading of a section of it.
 * Each heading is a stable anchor. Rename a heading and its entry together: `npm test` fails when one is missing.
 */
export const DOCS = {
  /** Administrators and members, and what a member can reach. */
  accounts: { page: 'production', heading: 'Accounts' },
  /** Installing an agent: the hub address it connects to. */
  addServer: { page: 'production', heading: 'Add a server' },
  /** The hub's own data: its database's backups, its secret key, and a restore. */
  backUpAndRestore: { page: 'production', heading: 'Back up and restore' },
  /** How servers drop banned addresses, and the addresses never banned. */
  bans: { page: 'production', heading: 'Banned addresses' },
  /** What the hub checks behind a CDN, and the firewall rule the origin check needs. */
  behindCdn: { page: 'production', heading: 'Behind a CDN' },
  /** The reverse proxy in front of the hub, and the client address it passes on (`HINOKO_TRUST_PROXY`). */
  httpsProxy: { page: 'production', heading: 'HTTPS with a reverse proxy' },
  /** Who may reach a domain and how large a request may be: behind a CDN, and the hub's checks. */
  domainLimits: { page: 'production', heading: 'Access limits' },
  /** What a domain that redirects answers: its destination, the path kept, the sign-in and the checks. */
  domainRedirects: { page: 'production', heading: 'Domains that redirect' },
  /** How scripts get through a project's sign-in protection with an access token. */
  gateTokens: { page: 'production', heading: 'Access tokens' },
  /** What each kind of notification channel needs, and what a webhook receives. */
  notificationChannels: { page: 'production', heading: 'Notification channels' },
  /** `HINOKO_PUBLIC_URL`: the hosts the hub answers, and the session cookie an `https` URL makes `Secure`. */
  publicUrl: { page: 'configuration', heading: 'Public URL' },
  /** How to fix each check of a server's security checklist. */
  firewallCheck: { page: 'production', heading: 'Firewall check' },
  sshSignIn: { page: 'production', heading: 'SSH sign-in' },
  openPorts: { page: 'production', heading: 'Open ports' },
  systemUpdates: { page: 'production', heading: 'System updates' },
  hubPort: { page: 'production', heading: 'Hub port' },
  twoFactor: { page: 'production', heading: 'Two-factor authentication' },
  /** Turning on a server's vulnerability scanner, what it scans and what the results mean. */
  vulnerabilities: { page: 'production', heading: 'Vulnerabilities' },
  /** The zones the tunnel's root certificate vouches for, and installing it again. */
  tunnelZones: { page: 'vpn', heading: 'Tunnel zones' },
  vpn: { page: 'vpn' },
} as const satisfies Record<string, { page: DocsPage; heading?: string }>

export type DocsSection = keyof typeof DOCS

/** The anchor GitHub gives a heading: lowercase, punctuation dropped, spaces to dashes. */
export function anchor(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-')
}

/**
 * The git ref of the docs of a hub version: its release tag (`v0.3.0`), or
 * `main`, the latest release, for a version that isn't one or isn't known yet.
 */
export function docsRef(version: string | undefined): string {
  return version && /^\d+\.\d+\.\d+$/.test(version) ? `v${version}` : 'main'
}

/** A link to a part of the docs, as they are at the hub's version. */
export function docsUrl(section: DocsSection, version: string | undefined): string {
  const docs: { page: DocsPage; heading?: string } = DOCS[section]
  return `${REPOSITORY}/blob/${docsRef(version)}/docs/${docs.page}.md${docs.heading ? `#${anchor(docs.heading)}` : ''}`
}
