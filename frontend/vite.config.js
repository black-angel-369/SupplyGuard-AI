import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    host: true,
    proxy: {
      '/api': {
        // E2E tests point the proxy at their own backend (frontend/e2e).
        target: process.env.SUPPLYGUARD_API_URL || 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  // Vitest (npm test): jsdom + React Testing Library.
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.js'],
    include: ['src/**/*.test.{js,jsx}'],
  },
})
