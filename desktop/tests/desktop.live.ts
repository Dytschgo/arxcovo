import { _electron as electron, expect, test } from '@playwright/test';
import { resolve } from 'node:path';
import { electronEnv } from './launch-env';
import { localHost, shot } from '../../ui/tests/live/evidence';

test('Electron signs in to the foreground daemon and revokes the real session', async () => {
  const info = test.info();
  const origin = info.project.use.baseURL!;
  const password = process.env.ARX_LIVE_PASSWORD;
  if (!password) throw new Error('The live launcher did not provision a test password');
  const app = await electron.launch({
    args: [
      `--user-data-dir=${info.outputPath('profile')}`,
      resolve('desktop/main.cjs'),
      `--dashboard-origin=${origin}`,
    ],
    env: electronEnv(),
  });
  try {
    const page = await app.firstWindow();
    const sessionStatus = () => page.evaluate(async () => (await fetch('/api/v1/session')).status);
    const simpleStatus = () => page.evaluate(async () => {
      const response = await fetch('/api/v1/simple-vms');
      return response.ok ? (await response.json()).status : response.status;
    });
    await expect(page.getByLabel('Password')).toBeVisible();
    expect(await simpleStatus()).toBe(401);
    expect(new URL(page.url()).origin).toBe(origin);
    expect(await sessionStatus()).toBe(401);
    await shot(page, 'desktop-login');

    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    const navigation = page.getByRole('navigation', { name: 'Main' });
    await expect(navigation).toBeVisible();
    await expect(page.getByRole('list', { name: 'Hosts' }).getByRole('listitem')).toHaveCount(1);
    expect(await sessionStatus()).toBe(200);
    const custody = await app.evaluate(async ({ BrowserWindow }) => {
      const session = BrowserWindow.getAllWindows()[0].webContents.session;
      const cookies = await session.cookies.get({});
      return {
        persistent: session.isPersistent(),
        cookies: cookies.map(({ secure, httpOnly, sameSite, session: transient }) => ({ secure, httpOnly, sameSite, transient })),
      };
    });
    expect(custody).toEqual({
      persistent: false,
      cookies: [{ secure: true, httpOnly: true, sameSite: 'strict', transient: true }],
    });
    await shot(page, 'desktop-hosts', await localHost(page));

    await page.reload();
    await expect(navigation).toBeVisible();
    if (process.env.ARX_LIVE_SIMPLE_VM_STATUS) {
      await page.getByRole('link', { name: 'VMs', exact: true }).click();
      await expect.poll(simpleStatus).toBe('connected');
      const section = page.getByRole('region', { name: 'Simple VMs', exact: true });
      await expect(section.getByText('No simple VMs right now.')).toBeVisible();
      await expect(section.locator('a, button, input, select')).toHaveCount(0);
    } else {
      expect(await simpleStatus()).toBe('disabled');
    }
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByLabel('Password')).toBeVisible();
    expect(await sessionStatus()).toBe(401);
    expect(await simpleStatus()).toBe(401);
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
