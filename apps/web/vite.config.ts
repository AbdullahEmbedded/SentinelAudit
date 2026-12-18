import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'cloudflare-pages-spa-redirects',
      closeBundle() {
        writeFileSync(resolve(__dirname, 'dist', '_redirects'), '/* /index.html 200\n', 'utf8');
      },
    },
  ],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:4170',
        changeOrigin: false,
      },
    },
  },
  build: {
    // public/ contains only the original UI-01 video. Bundle imported silent assets instead.
    copyPublicDir: false,
    outDir: 'dist',
    sourcemap: process.env.VITE_DEMO_MODE !== 'true',
  },
});
