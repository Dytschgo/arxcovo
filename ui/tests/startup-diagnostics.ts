import type { Page } from '@playwright/test';

// Report categories and counts only: titles, URLs, console text and errors may contain secrets.
export async function startupFailureDiagnostics(page: Page, elapsedMs: number) {
  const collect = async () => {
    const [state, consoleMessages, pageErrors] = await Promise.all([
      page.evaluate(() => {
        const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
        return {
          readyState: document.readyState,
          url: location.origin === 'http://127.0.0.1:5173' && location.pathname === '/' && !location.search && !location.hash ? 'expected' : 'other',
          title: document.title === 'Sign in · Arxcovo' ? 'expected' : document.title === 'Arxcovo' ? 'initial' : 'other',
          navigation: navigation ? {
            type: navigation.type,
            domContentLoaded: navigation.domContentLoadedEventEnd > 0,
            load: navigation.loadEventEnd > 0,
          } : null,
        };
      }),
      page.consoleMessages(),
      page.pageErrors(),
    ]);
    const oneOf = (value: unknown, allowed: readonly string[]) =>
      typeof value === 'string' && allowed.includes(value) ? value : 'other';
    return {
      state: {
        readyState: oneOf(state.readyState, ['loading', 'interactive', 'complete']),
        url: oneOf(state.url, ['expected', 'other']),
        title: oneOf(state.title, ['expected', 'initial', 'other']),
        navigation: state.navigation ? {
          type: oneOf(state.navigation.type, ['navigate', 'reload', 'back_forward', 'prerender']),
          domContentLoaded: state.navigation.domContentLoaded === true,
          load: state.navigation.load === true,
        } : null,
      },
      consoleCount: Math.min(consoleMessages.length, 200),
      pageErrorCount: Math.min(pageErrors.length, 200),
    };
  };

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const snapshot = await Promise.race([
      collect(),
      new Promise<null>(resolve => { timer = setTimeout(() => resolve(null), 1000); }),
    ]);
    return { elapsedMs: Math.round(elapsedMs), pollCount: null, snapshot };
  } catch {
    return { elapsedMs: Math.round(elapsedMs), pollCount: null, snapshot: null };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
