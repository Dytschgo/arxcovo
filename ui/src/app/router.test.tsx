import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';
import { useRoute } from './router';

function RouteConsumer() {
  const route = useRoute();
  return <div>{route.name === 'host' ? route.id : route.name}</div>;
}

function setHash(hash: string) {
  window.history.replaceState(null, '', hash);
}

afterEach(() => {
  cleanup();
  setHash('#/hosts');
});

describe('useRoute', () => {
  test('renders the initial location hash', () => {
    setHash('#/hosts/initial');
    render(<RouteConsumer />);
    expect(screen.getByText('initial')).toBeTruthy();
  });

  test('renders each queued event destination even when location is already ahead', () => {
    setHash('#/activity');
    render(<RouteConsumer />);
    const hostURL = new URL('#/hosts/atlas', window.location.href).href;
    const activityURL = new URL('#/activity', window.location.href).href;

    act(() => window.dispatchEvent(new HashChangeEvent('hashchange', { newURL: hostURL })));
    expect(screen.getByText('atlas')).toBeTruthy();
    act(() => window.dispatchEvent(new HashChangeEvent('hashchange', { newURL: activityURL })));
    expect(screen.getByText('activity')).toBeTruthy();
  });

  test.each(['', 'invalid URL'])('falls back to the location for an empty or invalid newURL (%s)', (newURL) => {
    setHash('#/hosts');
    render(<RouteConsumer />);
    setHash('#/activity');
    act(() => window.dispatchEvent(new HashChangeEvent('hashchange', { newURL })));
    expect(screen.getByText('activity')).toBeTruthy();
  });
});
