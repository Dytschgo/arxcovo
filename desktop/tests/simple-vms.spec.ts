import { _electron as electron, expect, test } from '@playwright/test';
import { resolve } from 'node:path';
import { electronEnv } from './launch-env';
import { startDashboard } from './dashboard-fixture';
import { auditText } from '../../ui/tests/contrast';
import { viewPartFailures } from '../../ui/tests/nontext-views';

test('simple VMs are read-only, lose stale rows on disconnect and recover', async () => {
  const info = test.info();
  const dashboard = await startDashboard('localhost');
  const temporary = { id: '1a'.repeat(16), kind: 'temporary', state: 'running', vcpus: 2, memoryMiB: 2048, diskGiB: 20, internet: false, expiresInSeconds: 810 };
  const fixed = { id: '2b'.repeat(16), kind: 'static', state: 'stopped', vcpus: 4, memoryMiB: 4096, diskGiB: 40, internet: false, expiresInSeconds: null };
  dashboard.simpleVms = () => ({ status: 'connected', vms: [temporary, fixed] });
  try {
    const app = await electron.launch({
      args: [`--user-data-dir=${info.outputPath('profile')}`, resolve('desktop/main.cjs'), `--dashboard-origin=${dashboard.origin}`],
      env: electronEnv(),
    });
    try {
      const page = await app.firstWindow();
      await page.getByLabel('Password').fill(dashboard.password);
      await page.getByRole('button', { name: 'Sign in' }).click();
      await page.getByRole('link', { name: 'VMs', exact: true }).click();
      const section = page.getByRole('region', { name: 'Simple VMs', exact: true });
      const table = section.getByRole('table');
      await expect(table.getByRole('row')).toHaveCount(3);
      await expect(section.getByText(temporary.id)).toBeVisible();
      await expect(section.getByText(fixed.id)).toBeVisible();
      await expect(section.locator('a, button, input, select')).toHaveCount(0);
      await expect(page.getByText('No virtual machines', { exact: true })).toHaveCount(0);

      for (const width of [1280, 390]) {
        await page.setViewportSize({ width, height: 800 });
        await expect.poll(() => page.evaluate(() => innerWidth)).toBe(width);
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
        const scroll = section.getByRole('region', { name: 'Simple VMs table' });
        await scroll.focus();
        await expect(scroll).toBeFocused();
        expect(await auditText(page)).toEqual({ contrast: [], opacityGroups: [] });
        expect(await viewPartFailures(page)).toEqual([]);
        await page.screenshot({ path: info.outputPath(`simple-${width}.png`), animations: 'disabled', fullPage: true });
      }

      dashboard.simpleVms = () => ({ status: 'unavailable', vms: [] });
      await expect(section.getByText('unavailable')).toBeVisible({ timeout: 10_000 });
      await expect(table).toHaveCount(0);
      expect(await auditText(page)).toEqual({ contrast: [], opacityGroups: [] });
      await expect(page.getByText(temporary.id)).toHaveCount(0);
      dashboard.simpleVms = () => ({ status: 'connected', vms: [] });
      await expect(section.getByText('No simple VMs right now.')).toBeVisible({ timeout: 10_000 });
      expect(dashboard.requests.filter(request => request.endsWith('/api/v1/simple-vms')).every(request => request.startsWith('GET '))).toBe(true);
      expect(dashboard.strangers).toEqual([]);
    } finally {
      await app.close();
    }
  } finally {
    await dashboard.close();
  }
});
