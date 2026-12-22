import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/health': 'http://127.0.0.1:8000',
      '/metrics': 'http://127.0.0.1:8000',
      '/analyze': 'http://127.0.0.1:8000',
      '/events': 'http://127.0.0.1:8000',
      '/policy': 'http://127.0.0.1:8000',
      '/policies': 'http://127.0.0.1:8000',
      '/gate': 'http://127.0.0.1:8000',
      '/confirmations': 'http://127.0.0.1:8000',
      '/agent': 'http://127.0.0.1:8000',
      '/defense': 'http://127.0.0.1:8000',
      '/canary': 'http://127.0.0.1:8000',
      '/studio': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
  },
});
