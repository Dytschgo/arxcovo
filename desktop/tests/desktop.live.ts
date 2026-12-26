import { _electron as electron, expect, test } from '@playwright/test';
import { resolve } from 'node:path';
import { localHost, shot } from '../../ui/tests/live/evidence';

test('Electron signs in to the foreground daemon and revokes the real session', async () => {
  const info = test.info();
  const origin = info.project.use.baseURL!;
  const { ARX_LIVE_PASSWORD: password, ...env } = process.env;
  delete env.ARX_LIVE_RUN;
  delete env.ELECTRON_RUN_AS_NODE;
  const app = await electron.launch({
    args: [
      `--user-data-dir=${info.outputPath('profile')}`,
      resolve('desktop/main.cjs'),
      `--dashboard-origin=${origin}`,
    ],
    env,
  });
  try {
    const page = await app.firstWindow();
    const sessionStatus = () => page.evaluate(async () => (await fetch('/api/v1/session')).status);
    await expect(page.getByLabel('Password')).toBeVisible();
    expect(new URL(page.url()).origin).toBe(origin);
    expect(await sessionStatus()).toBe(401);
    await shot(page, 'desktop-login');

    await page.getByLabel('Password').fill(password!);
    await page.getByRole('button', { name: 'Sign in' }).click();
    const navigation = page.getByRole('navigation', { name: 'Main' });
    await expect(navigation).toBeVisible();
    await expect(page.getByRole('list', { name: 'Hosts' }).getByRole('listitem')).toHaveCount(1);
    expect(await sessionStatus()).toBe(200);
    await shot(page, 'desktop-hosts', await localHost(page));

    await page.reload();
    await expect(navigation).toBeVisible();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByLabel('Password')).toBeVisible();
    expect(await sessionStatus()).toBe(401);
    const cookieCount = await app.evaluate(async ({ BrowserWindow }) => {
      const session = BrowserWindow.getAllWindows()[0].webContents.session;
      return (await session.cookies.get({})).length;
    });
    expect(cookieCount).toBe(0);
    await shot(page, 'desktop-logout');
  } finally {
    await app.close();
  }
});
