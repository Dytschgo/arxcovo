import { defineConfig } from 'vitest/config';
import { healthRevision, healthSnapshot } from './vite.config.ts';

export default defineConfig({ plugins: [healthSnapshot()], define: { __ARX_STANDIN__: 'true', __ARX_HEALTH_REVISION__: JSON.stringify(healthRevision()) }, test: { include: ['src/**/*.test.{ts,tsx}'], environment: 'jsdom', setupFiles: ['src/test-setup.ts'] } });
