import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The dev server proxies /api (and the OpenID Connect endpoints) to the hub: `http://hub:8080` in docker-compose.dev.yml,
// 127.0.0.1:8080 otherwise (not localhost: the hub listens on IPv4 only).
const hub = process.env.HINOKO_HUB_PROXY ?? 'http://127.0.0.1:8080'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    proxy: {
      '/api': { target: hub, ws: true },
      '/oidc': { target: hub },
      '/.well-known': { target: hub },
    },
  },
})
