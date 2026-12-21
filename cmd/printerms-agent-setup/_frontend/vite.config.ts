// ADR-0062
import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

const vmHMRHost = process.env.PRINTERMS_SETUP_HMR_HOST

export default defineConfig({
  plugins: [react()],
  test: { environment: 'jsdom' },
  server: vmHMRHost
    ? { host: '0.0.0.0', port: 5173, strictPort: true, hmr: { host: vmHMRHost, clientPort: 5173, protocol: 'ws' } }
    : undefined,
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
})
