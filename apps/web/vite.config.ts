import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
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
    sourcemap: true,
  },
});
