// One connection to one VNC server, from the first attempt to its end.
//
// noVNC's own `disconnect` event is "clean" for a click on Disconnect and also
// when the server or the network ends a working session. So this module keeps
// track of who ended it, and of which end the page has to explain.
//
// Phases, in the order they can happen:
//   connecting -> [signin -> connecting] -> connected -> disconnecting -> ended
// `ended` is final. There is no retry here: the page starts a new session only
// when the owner asks for it.

/** How long the other side may take to answer, before and after a sign-in. */
export const ANSWER_SECONDS = 20;

const ASKED_FOR = ['username', 'password'];

/**
 * Starts connecting at once. `show` gets { phase } plus `signingIn` while
 * connecting, `username` when signing in needs one, and `reason` at the end:
 * 'user', 'closed', 'unreachable', 'timeout', 'refused', 'unsupported' or
 * 'failed'.
 */
export function startSession({ RFB, target, url, viewOnly, fit, show, clock = globalThis }) {
  let phase = 'connecting';
  let reason = null;
  let connected = false;
  let timer;
  let rfb = null;

  function enter(next, detail) {
    phase = next;
    show({ phase, ...detail });
  }

  function waitForAnswer(signingIn) {
    clock.clearTimeout(timer);
    timer = clock.setTimeout(() => end('timeout'), ANSWER_SECONDS * 1000);
    enter('connecting', { signingIn });
  }

  function finish(otherwise) {
    if (phase === 'ended') return;
    clock.clearTimeout(timer);
    enter('ended', { reason: reason ?? otherwise });
  }

  function end(why) {
    if (phase === 'disconnecting' || phase === 'ended') return;
    reason ??= why;
    clock.clearTimeout(timer);
    enter('disconnecting');
    try {
      // noVNC reports the end when the socket has closed, at most 3 seconds later.
      rfb.disconnect();
    } catch {
      finish(why);
    }
  }

  function connect() {
    waitForAnswer(false);
    try {
      rfb = new RFB(target, url, { shared: true });
      // noVNC reads messages only after this task, so this is set in time.
      if (viewOnly) rfb.viewOnly = true;
      rfb.focusOnClick = !viewOnly;
      rfb.scaleViewport = fit;
      rfb.background = '#000';
      // Not in noVNC's API document. Shows a dot when the server hides the
      // pointer without drawing its own.
      rfb.showDotCursor = true;
    } catch {
      finish('failed');
      return;
    }
    rfb.addEventListener('connect', () => {
      connected = true;
      clock.clearTimeout(timer);
      enter('connected');
    });
    rfb.addEventListener('disconnect', ({ detail }) => {
      if (!connected) finish('unreachable');
      else finish(detail.clean ? 'closed' : 'failed');
    });
    rfb.addEventListener('securityfailure', () => { reason ??= 'refused'; });
    // The server wants its own key confirmed. TLS or loopback already decides
    // who the server is, and nobody can compare a raw key here.
    rfb.addEventListener('serververification', () => end('unsupported'));
    rfb.addEventListener('credentialsrequired', ({ detail }) => {
      // More bytes can repeat the event while the owner is still typing.
      if (phase !== 'connecting') return;
      if (detail.types.some(type => !ASKED_FOR.includes(type))) {
        end('unsupported');
        return;
      }
      clock.clearTimeout(timer);
      enter('signin', { username: detail.types.includes('username') });
    });
    // The 'clipboard' event has no listener on purpose: text from the other
    // side is dropped, and nothing here ever sends any.
  }

  connect();
  const inControl = () => phase === 'connected' && !viewOnly;
  return {
    disconnect: () => end('user'),
    /** For an exception that noVNC did not catch, such as too much data at once. */
    fail: () => end('failed'),
    signIn(credentials) {
      if (phase !== 'signin') return;
      waitForAnswer(true);
      rfb.sendCredentials(credentials);
    },
    setFit(on) {
      if (phase === 'connected') rfb.scaleViewport = on;
    },
    focus() {
      if (inControl()) rfb.focus({ preventScroll: true });
    },
    sendCtrlAltDel() {
      if (inControl()) rfb.sendCtrlAltDel();
    },
  };
}
