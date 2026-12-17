// The docs site, published to GitHub Pages from each release tag. Its pages
// are the Markdown files of the repository (src/docs-loader.ts): edit those.
import { defineConfig } from 'astro/config'
import starlight from '@astrojs/starlight'

/** A section of the production guide. */
const production = (label, anchor) => ({ label, link: `/production/#${anchor}` })

export default defineConfig({
  site: 'https://pmharquet.github.io',
  base: '/hinoko',
  integrations: [
    starlight({
      title: 'hinoko',
      description: 'A self-hosted control panel for the apps on your own Linux servers.',
      favicon: '/favicon.ico',
      // English only for now. A language is one more entry here, and its pages
      // fall back to English with a notice until they are translated.
      defaultLocale: 'root',
      locales: { root: { label: 'English', lang: 'en' } },
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/pmharquet/hinoko' }],
      editLink: { baseUrl: 'https://github.com/pmharquet/hinoko/edit/dev/site/' },
      customCss: [
        '@fontsource-variable/inter',
        '@fontsource-variable/jetbrains-mono',
        '@fontsource/zen-maru-gothic/latin-500.css',
        './src/styles/hinoko.css',
      ],
      components: {
        SiteTitle: './src/components/SiteTitle.astro',
        ThemeProvider: './src/components/ThemeProvider.astro',
        ThemeSelect: './src/components/ThemeSelect.astro',
      },
      // Heading links and asides in the repository's Markdown, read from outside src/.
      markdown: { processedDirs: ['..'] },
      expressiveCode: {
        themes: ['github-dark-default'],
        // System fonts, like GitHub: JetBrains Mono's web subsets have no
        // box-drawing characters, so the diagrams of the docs lost their alignment.
        styleOverrides: {
          codeFontFamily: "'Cascadia Mono', ui-monospace, SFMono-Regular, Menlo, 'DejaVu Sans Mono', Consolas, monospace",
        },
      },
      // The sidebar's links are sections of one page: no previous and next.
      pagination: false,
      // The groups of the production guide's table of tasks.
      sidebar: [
        {
          label: 'Set up',
          items: [
            { label: 'Running in production', link: '/production/' },
            production('Requirements', 'requirements'),
            production('Install', 'install'),
            production('HTTPS with a reverse proxy', 'https-with-a-reverse-proxy'),
            production('Firewall', 'firewall'),
            production('Add a server', 'add-a-server'),
            { label: 'VPN mode', link: '/vpn/' },
          ],
        },
        {
          label: 'Keep it running',
          items: [
            production('Update', 'update'),
            production('Verify the images', 'verify-the-images'),
            production('Build from source', 'build-from-source'),
            production('Back up and restore', 'back-up-and-restore'),
          ],
        },
        {
          label: 'Manage access',
          items: [
            production('Accounts', 'accounts'),
            production('Two-factor authentication', 'two-factor-authentication'),
            production('Hub security', 'hub-security'),
            production('Terminal', 'terminal'),
            { label: 'Sign in to other apps', link: '/oidc/' },
          ],
        },
        {
          label: 'Watch servers and projects',
          items: [
            production('Server resources', 'server-resources'),
            production('Projects', 'projects'),
            production('Network and domains', 'network-and-domains'),
            production('Reverse proxy', 'reverse-proxy'),
            production('Alerts', 'alerts'),
          ],
        },
        {
          label: 'Secure the servers',
          items: [
            production('Security checklist', 'security-checklist'),
            production('Attacks', 'attacks'),
            production('Banned addresses', 'banned-addresses'),
            production('Vulnerabilities', 'vulnerabilities'),
          ],
        },
        {
          label: 'Reference',
          items: [
            { label: 'Configuration', link: '/configuration/' },
            production('Troubleshooting', 'troubleshooting'),
            { label: 'Development', link: '/development/' },
          ],
        },
      ],
    }),
  ],
})
