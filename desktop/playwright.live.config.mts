import { defineConfig } from '@playwright/test';
import live from '../ui/tests/live/playwright.live.config';

// Reuse the production dashboard fixture, its private run directory and
// confirmed teardown. Keep this opt-in test separate from the UI fixtures.
export default defineConfig({
  ...live,
  testDir: './tests',
  testMatch: 'desktop.live.ts',
  timeout: 60_000,
});
