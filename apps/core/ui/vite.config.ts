import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// build.mjs passes the UI's source fingerprint (scripts/ui-fingerprint.mjs); it is stamped into index.html so a deploy
// and the live smoke test can tell a fresh UI from a stale one.
const stamp = process.env.THREATLINE_UI_BUILD;

// Forge Custom UI serves static files from a relative base.
export default defineConfig({
  base: './',
  plugins: [
    react(),
    { name: 'threatline-build-stamp', transformIndexHtml: () => (stamp ? [{ tag: 'meta', attrs: { name: 'threatline-build', content: stamp }, injectTo: 'head' }] : []) },
  ],
  build: { outDir: 'build', emptyOutDir: true, sourcemap: false, chunkSizeWarningLimit: 2000 },
});
