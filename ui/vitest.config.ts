import { defineConfig } from 'vitest/config';
import { healthRevision } from './vite.config.ts';

export default defineConfig({ define: { __ARX_STANDIN__: 'true', __ARX_HEALTH_REVISION__: JSON.stringify(healthRevision()) }, test: { include: ['src/**/*.test.{ts,tsx}'], environment: 'jsdom', setupFiles: ['src/test-setup.ts'] } });
