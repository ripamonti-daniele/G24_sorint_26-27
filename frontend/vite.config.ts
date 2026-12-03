import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const nid = id.replace(/\\/g, '/');
          if (!nid.includes('/node_modules/')) return;
          if (
            nid.includes('/node_modules/react/') ||
            nid.includes('/node_modules/react-dom/') ||
            nid.includes('/node_modules/scheduler/') ||
            nid.includes('/node_modules/zustand/') ||
            nid.includes('/node_modules/use-sync-external-store/')
          ) {
            return 'vendor-react';
          }
          if (nid.includes('/node_modules/echarts/')) {
            return 'vendor-echarts';
          }
          if (nid.includes('/node_modules/zrender/')) {
            return 'vendor-zrender';
          }
          if (nid.includes('/node_modules/@xyflow/') || nid.includes('/node_modules/d3-')) {
            return 'vendor-xyflow';
          }
          if (nid.includes('/node_modules/lucide-react/')) {
            return 'vendor-icons';
          }
        },
      },
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_API_PROXY || 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/ws': {
        target: process.env.VITE_WS_PROXY || 'ws://127.0.0.1:8000',
        ws: true,
      },
    },
  },
});
