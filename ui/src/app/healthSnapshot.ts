// The scoreboard snapshot built into this dashboard. The build inlines both
// committed files as text through `virtual:arx-health-snapshot`
// (ui/vite.config.ts, ui/healthSnapshotSource.ts), which refuses links,
// junctions, paths outside the checkout's metrics/ and oversized files, and
// __ARX_HEALTH_REVISION__ records the commit they were read from. Nothing here
// is fetched at runtime; a live endpoint is a follow-up.
import { baselineText, experimentsText } from 'virtual:arx-health-snapshot';
import { parseBaseline, parseExperiments, type Baseline, type Experiment } from './health';

export interface SnapshotRevision {
  /** Full commit id the files were read from, or null when the build had no Git. */
  commit: string | null;
  /** True when metrics/ had uncommitted changes at build time. */
  dirty: boolean;
}

export type HealthSnapshot =
  | { ok: true; baseline: Baseline; experiments: Experiment[]; revision: SnapshotRevision }
  | { ok: false; error: string; revision: SnapshotRevision };

export function loadSnapshot(baseline: string, experiments: string, revision: SnapshotRevision): HealthSnapshot {
  try {
    return { ok: true, baseline: parseBaseline(baseline), experiments: parseExperiments(experiments), revision };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error), revision };
  }
}

export const BUILT_SNAPSHOT: HealthSnapshot = loadSnapshot(baselineText, experimentsText, __ARX_HEALTH_REVISION__);
