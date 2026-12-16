import { defineCollection } from 'astro:content'
import { docsSchema } from '@astrojs/starlight/schema'
import { repositoryDocs } from './docs-loader'

export const collections = {
  docs: defineCollection({ loader: repositoryDocs(), schema: docsSchema() }),
}
