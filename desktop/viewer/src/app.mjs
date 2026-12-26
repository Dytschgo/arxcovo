/* global document, fetch, setTimeout, window */
// The viewer's page. It gets its one connection from the session's memory and
// shows what happens to it. Text from the other side is never shown.
import RFB from '@novnc/novnc';
import { ANSWER_SECONDS, startSession } from './session.mjs';

const $ = id => document.getElementById(id);
const screen = $('screen');
const form = $('signin');

const ENDS = {
  user: ['Disconnected', 'You ended this connection.'],
  closed: ['The connection ended', 'The remote side closed it, or the network failed.'],
  unreachable: ['Could not connect', 'No VNC server answered at the address in your device file. Check that the remote side and its WebSocket bridge are running.'],
  timeout: ['No answer', `The remote side did not finish connecting within ${ANSWER_SECONDS} seconds.`],
  refused: ['Sign-in refused', 'The remote side did not accept the sign-in. Check the password. After several attempts, some servers refuse everyone for a while.'],
  unsupported: ['This sign-in is not supported', 'The VNC server wants a kind of sign-in that this viewer does not have. Set the server to an ordinary VNC password.'],
  failed: ['The viewer stopped', 'It received something it cannot handle and closed the connection.'],
  spent: ['Nothing to connect to', 'Close this window and choose the device again in the Remote desktop menu.'],
};

let connection = null;
let session = null;
let phase = 'connecting';
let fit = true;
/** Ctrl+Alt+G was pressed, and the remote side still has to see both keys go up. */
let releasing = false;

const inControl = () => phase === 'connected' && !connection.viewOnly;

function statusText(view) {
  switch (view.phase) {
    case 'connecting': return view.signingIn ? 'Signing in' : 'Connecting';
    case 'signin': return 'Sign-in needed';
    case 'connected': return 'Connected';
    case 'disconnecting': return 'Disconnecting';
    default: return 'Not connected';
  }
}

function showKeyboard() {
  const remote = screen.contains(document.activeElement);
  $('keyboard').hidden = !inControl();
  $('keyboard-text').textContent = remote ? 'Keyboard: remote. Ctrl+Alt+G releases it' : 'Keyboard: this window';
}

function clearCredentials() {
  form.reset();
}

function show(view) {
  phase = view.phase;
  releasing = false;
  document.body.dataset.phase = phase;
  const status = statusText(view);
  $('status-text').textContent = status;
  $('busy-text').textContent = `${status}\u2026`;

  const busy = phase === 'connecting' || phase === 'disconnecting';
  $('panel').hidden = phase === 'connected';
  $('busy').hidden = !busy;
  form.hidden = phase !== 'signin';
  $('ended').hidden = phase !== 'ended';
  $('fit').hidden = phase !== 'connected';
  $('ctrl-alt-del').hidden = !inControl();
  $('disconnect').hidden = phase === 'disconnecting' || phase === 'ended';
  $('disconnect').textContent = phase === 'connected' ? 'Disconnect' : 'Cancel';
  // Tab from the buttons leads back to the remote screen.
  if (inControl()) screen.tabIndex = 0;
  else screen.removeAttribute('tabindex');

  if (phase !== 'signin') clearCredentials();
  if (phase === 'signin') {
    $('username-field').hidden = !view.username;
    $('username').required = view.username;
    (view.username ? $('username') : $('password')).focus();
  } else if (phase === 'connected') {
    const canvas = screen.querySelector('canvas');
    canvas?.setAttribute('role', connection.viewOnly ? 'img' : 'application');
    canvas?.setAttribute('aria-label', connection.viewOnly ? 'Remote screen, view only' : 'Remote screen. Ctrl+Alt+G releases the keyboard.');
    // The sign-in form that may have had the focus is gone.
    if (connection.viewOnly) $('fit').focus();
    else session.focus();
  } else if (phase === 'ended') {
    const [title, detail] = ENDS[view.reason];
    $('ended-title').textContent = title;
    $('ended-detail').textContent = view.reason === 'unreachable' && connection.url.startsWith('wss:')
      ? `${detail} This computer must also trust its certificate.`
      : detail;
    $('again').hidden = connection === null;
    // Not the button: someone may still be typing for the remote side.
    $('ended-title').focus();
  }
  showKeyboard();
}

/** Only the page's start and the owner's click on "Connect again" get here. */
function connect() {
  // `show` already runs inside this call, but uses `session` only once connected.
  session = startSession({ RFB, target: screen, url: connection.url, viewOnly: connection.viewOnly, fit, show });
}

form.addEventListener('submit', event => {
  event.preventDefault();
  const credentials = { password: $('password').value };
  if (!$('username-field').hidden) credentials.username = $('username').value;
  clearCredentials();
  session.signIn(credentials);
});
$('again').addEventListener('click', connect);
$('disconnect').addEventListener('click', () => session.disconnect());
$('fit').addEventListener('click', () => {
  fit = !fit;
  $('fit').setAttribute('aria-pressed', String(fit));
  session.setFit(fit);
});
$('ctrl-alt-del').addEventListener('click', () => {
  session.sendCtrlAltDel();
  session.focus();
});

screen.addEventListener('focus', () => session?.focus());
document.addEventListener('focusin', showKeyboard);
document.addEventListener('focusout', () => setTimeout(showKeyboard));

// The remote side gets every key, Tab included, so there must be a way out
// (WCAG 2.1.2). These listeners run before noVNC's. AltGr is also Ctrl+Alt on
// Windows and types characters, so it does not count.
window.addEventListener('keydown', event => {
  if (event.code !== 'KeyG' || !event.ctrlKey || !event.altKey || event.shiftKey || event.metaKey) return;
  if (event.getModifierState('AltGraph') || !inControl() || !screen.contains(document.activeElement)) return;
  event.preventDefault();
  event.stopImmediatePropagation();
  releasing = true;
}, true);
window.addEventListener('keyup', event => {
  if (!releasing || event.ctrlKey || event.altKey) return;
  releasing = false;
  // After noVNC has passed on this last key, so none stays down over there.
  setTimeout(() => { if (inControl()) $('fit').focus(); });
}, true);
window.addEventListener('blur', () => { releasing = false; });

// noVNC lets some errors through, for example for a message that is too large.
// A ResizeObserver notice also comes here, but without an error object.
window.addEventListener('error', event => {
  if (!event.error) return;
  event.preventDefault();
  session?.fail();
});
window.addEventListener('pagehide', () => session?.disconnect());

async function start() {
  try {
    const response = await fetch('connection.json');
    if (!response.ok) throw new Error('no connection');
    connection = await response.json();
  } catch {
    show({ phase: 'ended', reason: 'spent' });
    return;
  }
  $('device').textContent = connection.label;
  $('view-only').hidden = !connection.viewOnly;
  $('control').hidden = connection.viewOnly;
  document.body.dataset.mode = connection.viewOnly ? 'view' : 'control';
  connect();
}

await start();
