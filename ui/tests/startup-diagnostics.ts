import type { Page } from '@playwright/test';

// Report categories, timings and counts only. Titles, URLs, console text and errors may contain secrets.
export async function startupFailureDiagnostics(page: Page, elapsedMs: number) {
  const oneOf = (value: unknown, allowed: readonly string[]) =>
    typeof value === 'string' && allowed.includes(value) ? value : 'other';
  const eventTime = (value: unknown) =>
    typeof value === 'number' && Number.isFinite(value) && value > 0 ? Math.round(value) : null;
  const snapshot: {
    state: null | {
      readyState: string;
      url: string;
      title: string;
      navigation: null | { type: string; domContentLoadedMs: number | null; loadMs: number | null };
    };
    consoleCount: number | null;
    pageErrorCount: number | null;
  } = { state: null, consoleCount: null, pageErrorCount: null };

  // Each request can fail or stall independently. Never include its error text.
  const pending = [
    Promise.resolve().then(async () => {
      const state = await page.evaluate(() => {
        const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
        return {
          readyState: document.readyState,
          url: location.origin === 'http://127.0.0.1:5173' && location.pathname === '/' && !location.search && !location.hash ? 'expected' : 'other',
          title: document.title === 'Sign in · Arxcovo' ? 'expected' : document.title === 'Arxcovo' ? 'initial' : 'other',
          navigation: navigation ? {
            type: navigation.type,
            domContentLoadedMs: navigation.domContentLoadedEventEnd,
            loadMs: navigation.loadEventEnd,
          } : null,
        };
      });
      snapshot.state = {
        readyState: oneOf(state.readyState, ['loading', 'interactive', 'complete']),
        url: oneOf(state.url, ['expected', 'other']),
        title: oneOf(state.title, ['expected', 'initial', 'other']),
        navigation: state.navigation ? {
          type: oneOf(state.navigation.type, ['navigate', 'reload', 'back_forward', 'prerender']),
          domContentLoadedMs: eventTime(state.navigation.domContentLoadedMs),
          loadMs: eventTime(state.navigation.loadMs),
        } : null,
      };
    }),
    Promise.resolve().then(async () => { snapshot.consoleCount = Math.min((await page.consoleMessages()).length, 200); }),
    Promise.resolve().then(async () => { snapshot.pageErrorCount = Math.min((await page.pageErrors()).length, 200); }),
  ];

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      Promise.allSettled(pending),
      new Promise<void>(resolve => { timer = setTimeout(resolve, 1000); }),
    ]);
    return { elapsedMs: Math.round(elapsedMs), pollCount: null, snapshot: { ...snapshot } };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
