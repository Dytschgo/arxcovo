import type { Page } from '@playwright/test';
import path from 'node:path';

const SHOTS = process.env.ARX_LIVE_SHOTS!;

/** Identity of the real local host, used only to mask it in screenshots. */
interface HostIdentity { id: string; name: string }

export async function localHost(page: Page): Promise<HostIdentity> {
  return page.evaluate(async () => {
    const { hosts } = await (await fetch('/api/v1/hosts')).json();
    return { id: hosts[0].id, name: hosts[0].name };
  });
}

/**
 * Screenshots are committed as M6 evidence, so every host-identifying region
 * (host name and id, OS, CPU, memory and disk) is painted over by Playwright's
 * deterministic mask before the PNG is written. The Night Orbit views mark
 * those regions with `data-host-identity` (host bento tiles, VM resources);
 * a board column's head (`.col-h`) and the terminal's host list carry the
 * same facts. Animations are disabled so the logo is never caught half drawn.
 */
export async function shot(page: Page, name: string, host?: HostIdentity) {
  const mask = host
    ? [
      page.getByText(host.name),
      page.getByText(host.id),
      page.locator('select', { hasText: host.name }),
      page.locator('[data-host-identity], .col-h, .host-pick, .term-head'),
    ]
    : [];
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true, mask, maskColor: '#7c8794', animations: 'disabled' });
}
