import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import path from 'node:path'

export default defineConfig(({ mode }) => {
  const role = mode === 'client' ? 'client' : 'server'
  return {
    plugins: [vue()],
    base: './',
    define: {
      __APP_ROLE__: JSON.stringify(role),
    },
    build: {
      outDir: path.resolve(__dirname, `../apps/${role}/frontend/dist`),
      emptyOutDir: true,
      target: 'es2020',
      chunkSizeWarningLimit: 2000,
    },
  }
})
