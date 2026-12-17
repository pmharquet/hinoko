import { readFile, readdir } from 'node:fs/promises'
import { basename, join, posix, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { Loader, LoaderContext } from 'astro/loaders'

/** The checkout's root, which holds `README.md` and `docs/`: Astro runs in `site/`. */
const ROOT = resolve(process.cwd(), '..')
const DOCS = join(ROOT, 'docs')
const README = join(ROOT, 'README.md')

/** Where links to the repository's other files go: `main`, the latest release. */
const SOURCE = 'https://github.com/pmharquet/hinoko/blob/main'
/** Where its images are read from: the same files, served as they are. */
const RAW = 'https://raw.githubusercontent.com/pmharquet/hinoko/main'

/**
 * The docs collection, read from the Markdown files of the repository as they
 * are: `docs/<page>.md` becomes the page `<page>`, and `README.md` the home page.
 * Each file's `# Title` becomes the page title, and its links to other files
 * are turned into links of the site.
 */
export function repositoryDocs(): Loader {
  return {
    name: 'hinoko-repository-docs',
    async load(context) {
      const base = context.config.base.replace(/\/$/, '')
      const pages = (await readdir(DOCS)).filter((file) => file.endsWith('.md')).map((file) => basename(file, '.md'))
      const load = async (file: string) => {
        const id = file === README ? 'index' : basename(file, '.md')
        context.store.set(await entry(context, file, id, pages, base))
      }

      context.store.clear()
      await load(README)
      for (const page of pages) await load(join(DOCS, `${page}.md`))

      context.watcher?.add([DOCS, README])
      context.watcher?.on('change', (file) => {
        const path = resolve(file)
        if (path === README || (path.startsWith(DOCS) && path.endsWith('.md'))) void load(path)
      })
    },
  }
}

async function entry(context: LoaderContext, file: string, id: string, pages: string[], base: string) {
  const text = await readFile(file, 'utf8')
  const title = /^# (.+?)\r?$/m.exec(text)
  if (!title) throw new Error(`${relative(ROOT, file)} has no "# Title" line`)

  let body = text.slice(title.index + title[0].length)
  let data: Record<string, unknown> = { title: title[1] }
  if (id === 'index') {
    // The README's first paragraph is the tagline of the home page.
    const intro = /^\s*(.+?)\r?\n\r?\n/s.exec(body)
    if (intro) body = body.slice(intro[0].length)
    data = { ...data, template: 'splash', hero: { tagline: intro?.[1], actions: HERO_ACTIONS(base) } }
  }

  body = siteLinks(body, posix.dirname(relative(ROOT, file).replaceAll('\\', '/')), pages, base)
  const filePath = relative(process.cwd(), file).replaceAll('\\', '/')
  return {
    id,
    data: await context.parseData({ id, data, filePath }),
    body,
    filePath,
    digest: context.generateDigest(text),
    rendered: await context.renderMarkdown(body, { fileURL: pathToFileURL(file) }),
  }
}

const HERO_ACTIONS = (base: string) => [
  { text: 'Install', link: `${base}/production/#install`, icon: 'right-arrow' },
  { text: 'GitHub', link: 'https://github.com/pmharquet/hinoko', icon: 'github', variant: 'minimal' },
]

/**
 * Turns the relative links of a Markdown file of folder `dir` into links of the
 * site: a page of `docs/` to its page, an image to the file itself, any other
 * file of the repository to GitHub. Code blocks are left as they are.
 */
export function siteLinks(markdown: string, dir: string, pages: string[], base: string): string {
  return markdown
    .split(/(^ *```[^]*?^ *```)/m)
    .map((part, i) =>
      i % 2 === 1
        ? part
        : part.replace(/(!\[[^\]]*)?\]\(([^)\s#][^)\s]*?)(#[^)\s]*)?\)/g, (link, image = '', target: string, hash = '') => {
            if (/^[a-z][a-z+.-]*:/i.test(target)) return link
            const path = posix.normalize(posix.join(dir, target))
            if (image) return `${image}](${RAW}/${path})`
            const page = /^docs\/([^/]+)\.md$/.exec(path)?.[1]
            if (page && pages.includes(page)) return `](${base}/${page}/${hash})`
            return `](${SOURCE}/${path}${hash})`
          }),
    )
    .join('')
}
