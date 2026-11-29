/// <reference types="vite/client" />

/** True only for the Vite dev server and Vitest (ui/vite.config.ts, ui/vitest.config.ts). */
declare const __ARX_STANDIN__: boolean;

/** Commit the Health page's metrics/ snapshot was built from (ui/vite.config.ts `healthRevision`). */
declare const __ARX_HEALTH_REVISION__: { commit: string | null; dirty: boolean };

/** The committed metrics/ files, validated and bounded at build time (ui/vite.config.ts `healthSnapshot`). */
declare module 'virtual:arx-health-snapshot' {
  export const baselineText: string;
  export const experimentsText: string;
}
