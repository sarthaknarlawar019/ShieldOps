import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'
import { defineConfig, loadEnv } from 'vite'

export default defineConfig(({ mode }) => {
  const root = fileURLToPath(new URL('../', import.meta.url))
  const env = loadEnv(mode, root, ['SHIELDOPS_PORT', 'DEV_FRONTEND_PORT'])
  return {
    plugins: [react(), tailwindcss()],
    server: {
      host: '127.0.0.1', port: Number(env.DEV_FRONTEND_PORT || 5173), strictPort: true,
      proxy: { '/api': `http://127.0.0.1:${env.SHIELDOPS_PORT || 3001}` },
    },
  }
})
