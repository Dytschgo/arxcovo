import { useEffect, useRef } from 'react';
import type { ArxApi } from './api/types';
import { AppProviders, useApi, useSession } from './app/context';
import { href, useRoute, type Route } from './app/router';
import { Icon, Logo, type IconName } from './app/icons';
import { Search } from './app/Search';
import { Loading, Page, ViewBoundary } from './app/ui';
import { ActivityView } from './app/views/ActivityView';
import { ConsoleView } from './app/views/ConsoleView';
import { HealthView } from './app/views/HealthView';
import { HostDetailView } from './app/views/HostDetailView';
import { HostsView } from './app/views/HostsView';
import { LoginView } from './app/views/LoginView';
import { TerminalView } from './app/views/TerminalView';
import { VmDetailView } from './app/views/VmDetailView';
import { VmsView } from './app/views/VmsView';

// Night Orbit top bar (docs/design/night-orbit/_shell.html): icon nav where
// only the current section shows its word; the others keep it for assistive
// technology. Dark only, so there is no theme control.
const NAV: { label: string; icon: IconName; route: Route; matches: Route['name'][] }[] = [
  { label: 'Hosts', icon: 'hosts', route: { name: 'hosts' }, matches: ['hosts', 'host'] },
  { label: 'VMs', icon: 'vm', route: { name: 'vms' }, matches: ['vms', 'vm', 'console'] },
  { label: 'Activity', icon: 'act', route: { name: 'activity' }, matches: ['activity'] },
  { label: 'Terminal', icon: 'term', route: { name: 'terminal', hostId: null }, matches: ['terminal'] },
  { label: 'Health', icon: 'gauge', route: { name: 'health' }, matches: ['health'] },
];

export function DemoBanner() {
  return (
    <div className="demo-banner" role="note" aria-label="Demo data">
      <strong>Demo data.</strong> This dashboard is using the built-in stand-in adapter, not a real arxd. Nothing you see is live.
    </div>
  );
}

function View({ route }: { route: Route }) {
  switch (route.name) {
    case 'hosts': return <HostsView />;
    case 'host': return <HostDetailView id={route.id} />;
    case 'vms': return <VmsView />;
    case 'vm': return <VmDetailView id={route.id} />;
    case 'console': return <ConsoleView id={route.id} />;
    case 'activity': return <ActivityView />;
    case 'terminal': return <TerminalView hostId={route.hostId} />;
    case 'health': return <HealthView />;
    case 'login': return <HostsView />;
    case 'not_found':
      return (
        <Page title="Page not found">
          <div className="calm">
            <Icon name="search" />
            <p className="calm-title">Nothing lives at this address.</p>
            <p>Check the link, or use the search to jump to a host, VM or tool.</p>
            <a className="button" href={href({ name: 'hosts' })}><Icon name="back" />Go to hosts</a>
          </div>
        </Page>
      );
  }
}

function Shell() {
  const api = useApi();
  const { state, logout, logoutError } = useSession();
  const route = useRoute();
  const main = useRef<HTMLElement>(null);

  useEffect(() => {
    if (state.status === 'authenticated' && route.name === 'login') window.location.replace(href({ name: 'hosts' }));
  }, [state.status, route.name]);

  let body;
  if (state.status === 'checking') body = <div className="login"><Loading label="Checking your session…" /></div>;
  else if (state.status === 'anonymous') body = <LoginView notice={state.notice} error={state.error} />;
  else {
    body = (
      <div className="shell">
        <header className="top">
          <a className="brand" href={href({ name: 'hosts' })} aria-label="Arxcovo home"><Logo />arxcovo</a>
          <nav className="nav" aria-label="Main">
            {NAV.map(item => {
              const current = item.matches.includes(route.name);
              return (
                <a key={item.label} href={href(item.route)} aria-current={current ? 'page' : undefined} title={current ? undefined : item.label}>
                  <Icon name={item.icon} />
                  <span className={current ? 'nav-word' : 'visually-hidden'}>{item.label}</span>
                </a>
              );
            })}
          </nav>
          <span className="spacer" />
          <Search />
          <span className="me" title="Signed in"><span className="visually-hidden">Signed in as </span>{state.session.user.name}</span>
          <button type="button" className="signout" onClick={() => void logout()} title="Sign out">
            <Icon name="signout" />
            <span className="visually-hidden">Sign out</span>
          </button>
        </header>
        <main id="main" ref={main} tabIndex={-1}>
          {logoutError ? (
            <div className="banner-error" role="alert">
              <p><strong>Sign-out failed.</strong> {logoutError} You are still signed in on this host.</p>
              <button type="button" className="button" onClick={() => void logout()}>Try sign-out again</button>
            </div>
          ) : null}
          <ViewBoundary resetKey={href(route)}>
            <View route={route} />
          </ViewBoundary>
        </main>
      </div>
    );
  }

  return (
    <div className="app">
      <button type="button" className="skip-link" onClick={() => (main.current ?? document.querySelector<HTMLElement>('main, form'))?.focus()}>Skip to content</button>
      {api.kind === 'standin' ? <DemoBanner /> : null}
      {body}
    </div>
  );
}

export function App({ api }: { api: ArxApi }) {
  return (
    <AppProviders api={api}>
      <Shell />
    </AppProviders>
  );
}
