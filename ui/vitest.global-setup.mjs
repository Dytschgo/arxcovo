// Regenerates the Health page's scoreboard snapshot before any Vitest run, so
// `npx vitest` works without the npm script and never tests a stale snapshot.
import { generateHealthSnapshot } from './scripts/health-snapshot.mjs';

export default function setup() {
  generateHealthSnapshot();
}
