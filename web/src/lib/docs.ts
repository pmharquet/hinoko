/** The docs site, built from `docs/` of the latest release. */
const SITE = 'https://pmharquet.github.io/hinoko'

/** A page of the docs, `docs/<page>.md`, at `<SITE>/<page>/`. */
export type DocsPage = 'configuration' | 'development' | 'oidc' | 'production' | 'vpn'

/**
 * The parts of the docs the UI links to: a page, and the heading of a section of it.
 * Each heading is a stable anchor. Rename a heading and its entry together: `npm test` fails when one is missing.
 */
export const DOCS = {
  /** The AI analysis of alerts: providers, local models, limits and what is sent. */
  aiAnalysis: { page: 'production', heading: 'AI analysis' },
  /** A project's AI workspaces: what one is, how to drive it, review and push its work, remove or delete it. */
  aiWorkspaces: { page: 'production', heading: 'AI workspaces' },
  /** The AI agents a workspace runs: the built-in presets, and what a custom one needs. */
  aiPresets: { page: 'production', heading: 'AI agent presets' },
  /** API keys, subscription tokens and push access: who gets them, and where they go. */
  aiCredentials: { page: 'production', heading: 'AI workspace credentials' },
  /** Connecting an AI client over MCP: its token, the config of each client, and what it reads. */
  mcp: { page: 'production', heading: 'AI clients' },
  /** Administrators and members, and what a member can reach. */
  accounts: { page: 'production', heading: 'Accounts' },
  /** What the attacks page collects, where from, and the location databases. */
  attacks: { page: 'production', heading: 'Attacks' },
  /** Installing an agent: the hub address it connects to. */
  addServer: { page: 'production', heading: 'Add a server' },
  /** The rule that bans attacking addresses on its own: what it counts, and what it spares. */
  automaticBans: { page: 'production', heading: 'Automatic bans' },
  /** Each server's token: shown once, only its hash kept, and the commands that issue and revoke it. */
  agentTokens: { page: 'configuration', heading: 'Tokens' },
  /** The hub's own data: its database's backups, its secret key, and a restore. */
  backUpAndRestore: { page: 'production', heading: 'Back up and restore' },
  /** A project's backups: where the archive goes, what it holds, restoring and automatic backups. */
  backups: { page: 'production', heading: 'Backups' },
  /** How servers drop banned addresses, and the addresses never banned. */
  bans: { page: 'production', heading: 'Banned addresses' },
  /** What the hub checks behind a CDN, and the firewall rule the origin check needs. */
  behindCdn: { page: 'production', heading: 'Behind a CDN' },
  /** What a back-channel logout URI receives, and when. */
  backchannelLogout: { page: 'oidc', heading: 'Back-channel logout' },
  /** How the agent reaches Docker, and what the container lists and the logs page show. */
  containers: { page: 'production', heading: 'Containers and logs' },
  /** What the databases section reads, how it signs in, and its read-only bounds. */
  databases: { page: 'production', heading: 'Databases' },
  /** What a deployment runs, how, and how the built-in hinoko project updates itself. */
  deployment: { page: 'production', heading: 'Deployment' },
  /** Who may reach a domain and how large a request may be: behind a CDN, and the hub's checks. */
  domainLimits: { page: 'production', heading: 'Access limits' },
  /** What a domain that redirects answers: its destination, the path kept, the sign-in and the checks. */
  domainRedirects: { page: 'production', heading: 'Domains that redirect' },
  /** The hub's settings: what each environment variable does, the session cookie and the trusted proxy among them. */
  environment: { page: 'configuration', heading: 'Environment variables' },
  /** How scripts get through a project's sign-in protection with an access token. */
  gateTokens: { page: 'production', heading: 'Access tokens' },
  /** What each kind of notification channel needs, and what a webhook receives. */
  notificationChannels: { page: 'production', heading: 'Notification channels' },
  /** A project without git: what it lacks, and the agent version it needs. */
  foldersWithoutGit: { page: 'production', heading: 'Folders without git' },
  /** Apps that sign in with hinoko over OpenID Connect. */
  oidc: { page: 'oidc' },
  /** Registering an app: each field, with an example redirect URI. */
  oidcApps: { page: 'oidc', heading: 'Register an app' },
  /** Turning the OpenID Connect provider on with the hub's public address. */
  oidcSetup: { page: 'oidc', heading: 'Turn it on' },
  production: { page: 'production' },
  /** What the access log writes, where to read it, and what it never writes. */
  accessLog: { page: 'production', heading: 'Access log' },
  /** A domain that leads to a container: which container, its networks, and the 502 while it isn't reached. */
  domainContainers: { page: 'production', heading: 'Domains that lead to a container' },
  /** What the reverse proxy serves, what it needs (DNS, ports 80 and 443) and its certificates. */
  reverseProxy: { page: 'production', heading: 'Reverse proxy' },
  /** Why the reverse proxy did not start, and what to stop or mount. */
  proxyNotStarting: { page: 'production', heading: 'The reverse proxy does not start' },
  /** A domain's response headers: where they apply, the rules for names and values, the reserved names. */
  responseHeaders: { page: 'production', heading: 'Response headers' },
  /** What a project is, and how to add one. */
  projects: { page: 'production', heading: 'Projects' },
  /** A git project marked "Not found" while its folder is on the server. */
  projectNotFound: { page: 'production', heading: 'A git project shows "Not found" while its folder is there' },
  /** A project's sign-in protection: who gets in, open paths, sessions, and the tunnel. */
  protectedDomains: { page: 'production', heading: 'Protected domains' },
  /** How to fix each check of a server's security checklist. */
  firewallCheck: { page: 'production', heading: 'Firewall check' },
  sshSignIn: { page: 'production', heading: 'SSH sign-in' },
  openPorts: { page: 'production', heading: 'Open ports' },
  systemUpdates: { page: 'production', heading: 'System updates' },
  hubPort: { page: 'production', heading: 'Hub port' },
  twoFactor: { page: 'production', heading: 'Two-factor authentication' },
  /** Updating the hub and the agents to a new release. */
  update: { page: 'production', heading: 'Update' },
  /** Following a branch or releases, fetches and switching version. */
  versions: { page: 'production', heading: 'Versions' },
  /** Turning on a server's vulnerability scanner, what it scans and what the results mean. */
  vulnerabilities: { page: 'production', heading: 'Vulnerabilities' },
  /** What a one-off scan does on a server without a scanner, and what it leaves. */
  vulnerabilityOneOff: { page: 'production', heading: 'One-off scan' },
  /** Marking a vulnerability as needing no action, and reopening it. */
  vulnerabilityDismiss: { page: 'production', heading: 'Dismiss a vulnerability' },
  /** The zones the tunnel's root certificate vouches for, and installing it again. */
  tunnelZones: { page: 'vpn', heading: 'Tunnel zones' },
  vpn: { page: 'vpn' },
} as const satisfies Record<string, { page: DocsPage; heading?: string }>

export type DocsSection = keyof typeof DOCS

/** The anchor of a heading, the same on the site and on GitHub: lowercase, punctuation dropped, spaces to dashes. */
export function anchor(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-')
}

/** A link to a part of the docs site. */
export function docsUrl(section: DocsSection): string {
  const docs: { page: DocsPage; heading?: string } = DOCS[section]
  return `${SITE}/${docs.page}/${docs.heading ? `#${anchor(docs.heading)}` : ''}`
}
