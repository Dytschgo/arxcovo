import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// Builds the viewer's page into desktop/viewer/dist, which main.cjs serves
// from memory: `vite build desktop/viewer`, from the repository root.

const NOVNC = '1.7.0';
const GEIST_LICENSE = fileURLToPath(new URL('../../ui/public/fonts/OFL-LICENSE.txt', import.meta.url));

/**
 * Minifying drops license comments, so the notices of everything in the bundle
 * go into a file beside it. The app does not serve .txt files. Also stops the
 * build for another noVNC version, because src/session.mjs depends on details
 * of this one.
 */
function thirdPartyNotices() {
  return {
    name: 'arx-viewer-notices',
    apply: 'build',
    generateBundle(_options, bundle) {
      const modules = Object.values(bundle)
        .flatMap(output => output.type === 'chunk' ? Object.keys(output.modules) : [])
        .filter(id => /[\\/]@novnc[\\/]novnc[\\/]/.test(id))
        .map(id => id.split('?')[0]);
      const entry = modules.find(id => /[\\/]novnc[\\/]core[\\/]rfb\.js$/.test(id));
      if (!entry) this.error('noVNC is not in the viewer bundle');
      const root = dirname(dirname(entry));
      const read = file => readFileSync(join(root, file), 'utf8');
      const { version } = JSON.parse(read('package.json'));
      if (version !== NOVNC) this.error(`the viewer is written for noVNC ${NOVNC}, not ${version}`);

      const headers = modules.sort()
        .flatMap(id => readFileSync(id, 'utf8').match(/\/\*[\s\S]*?\*\//g) ?? [])
        .filter(comment => /copyright|licen[cs]e/i.test(comment));
      this.emitFile({
        type: 'asset',
        fileName: 'THIRD-PARTY.txt',
        source: [
          `noVNC ${version}, unmodified, minified into this folder's script.\nSource: https://github.com/novnc/noVNC/tree/v${version}`,
          read('LICENSE.txt'),
          read('docs/LICENSE.MPL-2.0'),
          `pako, part of noVNC\n\n${read('vendor/pako/LICENSE')}`,
          `Notices in the noVNC source files\n\n${[...new Set(headers)].join('\n\n')}`,
          `Geist font\n\n${readFileSync(GEIST_LICENSE, 'utf8')}`,
        ].join('\n\n----------------------------------------\n\n'),
      });
    },
  };
}

export default defineConfig({
  base: './',
  publicDir: false,
  plugins: [thirdPartyNotices()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // Electron's own Chromium is the only target, and noVNC awaits at top level.
    target: 'esnext',
    // The page's policy allows data: for images only.
    assetsInlineLimit: 0,
    modulePreload: false,
  },
});
