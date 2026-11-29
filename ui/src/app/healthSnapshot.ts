// The scoreboard snapshot built into this dashboard. ui/scripts/health-snapshot.mjs
// validates the two repo-tracked scoreboard files at build time and writes
// them, with the commit they were read from, to the generated JSON imported
// here; that file is the page's only scoreboard input (nothing in ui/ imports
// metrics/ directly, ui/metrics-imports.test.mjs). The texts are parsed again
// here with the same parser, so the page can only ever show what passed it.
// Nothing is fetched at runtime; a live endpoint is a follow-up.
import generated from '../generated/health-snapshot.json';
import { parseBaseline, parseExperiments, type Baseline, type Experiment } from './health';

export interface SnapshotRevision {
  /** Full commit id the files were read from, or null when the build had no Git. */
  commit: string | null;
  /** True when the scoreboard files had uncommitted changes at build time. */
  dirty: boolean;
}

/** The shape ui/scripts/health-snapshot.mjs writes. */
export interface GeneratedSnapshot {
  revision: SnapshotRevision;
  baseline: string;
  experiments: string;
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

const built: GeneratedSnapshot = generated;

export const BUILT_SNAPSHOT: HealthSnapshot = loadSnapshot(built.baseline, built.experiments, built.revision);
