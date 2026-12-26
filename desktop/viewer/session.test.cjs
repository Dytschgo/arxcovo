'use strict';
/* global Event, EventTarget */
// Unit tests for one connection's phases (src/session.mjs). noVNC and the
// clock are stand-ins; the real noVNC runs in desktop/tests/vnc-viewer.spec.ts.
const assert = require('node:assert/strict');
const { test } = require('node:test');

const loading = import('./src/session.mjs');

async function start({ viewOnly = true, broken = false } = {}) {
  const { ANSWER_SECONDS, startSession } = await loading;
  const shown = [];
  const timers = new Map();
  class RFB extends EventTarget {
    static latest = null;
    constructor(target, url, options) {
      super();
      if (broken) throw new Error('fake');
      Object.assign(this, { target, url, options, calls: [] });
      RFB.latest = this;
    }
    disconnect() { this.calls.push(['disconnect']); }
    sendCredentials(credentials) { this.calls.push(['sendCredentials', credentials]); }
    sendCtrlAltDel() { this.calls.push(['sendCtrlAltDel']); }
    focus(options) { this.calls.push(['focus', options]); }
  }
  let next = 1;
  const clock = {
    setTimeout(run, ms) { timers.set(next, { run, ms }); return next++; },
    clearTimeout(id) { timers.delete(id); },
  };
  const session = startSession({ RFB, target: 'target', url: 'wss://vnc.example.test/x', viewOnly, fit: true, show: view => shown.push(view), clock });
  return {
    ANSWER_SECONDS, rfb: RFB.latest, session, shown, timers,
    last: () => shown.at(-1),
    fire: (name, detail = {}) => RFB.latest.dispatchEvent(Object.assign(new Event(name), { detail })),
    expire() {
      assert.equal(timers.size, 1);
      const [[id, { run }]] = timers;
      timers.delete(id);
      run();
    },
  };
}

test('a watched screen connects, sends nothing and ends on request', async () => {
  const s = await start();
  assert.deepEqual(s.shown, [{ phase: 'connecting', signingIn: false }]);
  assert.equal(s.rfb.url, 'wss://vnc.example.test/x');
  // Others stay connected, and no password is given in advance.
  assert.deepEqual(s.rfb.options, { shared: true });
  assert.equal(s.rfb.viewOnly, true);
  assert.equal(s.rfb.focusOnClick, false);
  assert.equal(s.rfb.scaleViewport, true);
  s.fire('connect');
  assert.deepEqual(s.last(), { phase: 'connected' });
  assert.equal(s.timers.size, 0);

  s.session.focus();
  s.session.sendCtrlAltDel();
  assert.deepEqual(s.rfb.calls, []);
  s.session.setFit(false);
  assert.equal(s.rfb.scaleViewport, false);

  s.session.disconnect();
  s.session.disconnect();
  assert.deepEqual(s.last(), { phase: 'disconnecting' });
  assert.deepEqual(s.rfb.calls, [['disconnect']]);
  s.fire('disconnect', { clean: true });
  assert.deepEqual(s.last(), { phase: 'ended', reason: 'user' });
});

test('control must be chosen, and then works only while connected', async () => {
  const s = await start({ viewOnly: false });
  assert.equal(s.rfb.viewOnly, undefined); // noVNC's own default is control
  assert.equal(s.rfb.focusOnClick, true);
  s.session.sendCtrlAltDel();
  s.session.focus();
  assert.deepEqual(s.rfb.calls, []);
  s.fire('connect');
  s.session.focus();
  s.session.sendCtrlAltDel();
  assert.deepEqual(s.rfb.calls, [['focus', { preventScroll: true }], ['sendCtrlAltDel']]);
});

test('a password is asked for only when the server wants one, and once per question', async () => {
  const s = await start();
  s.session.signIn({ password: 'too early' });
  assert.deepEqual(s.rfb.calls, []);
  s.fire('credentialsrequired', { types: ['password'] });
  assert.deepEqual(s.last(), { phase: 'signin', username: false });
  // The owner may take their time, and a repeated event must not clear the form.
  assert.equal(s.timers.size, 0);
  const before = s.shown.length;
  s.fire('credentialsrequired', { types: ['password'] });
  assert.equal(s.shown.length, before);

  s.session.signIn({ password: 'fixture' });
  assert.deepEqual(s.last(), { phase: 'connecting', signingIn: true });
  assert.deepEqual(s.rfb.calls, [['sendCredentials', { password: 'fixture' }]]);
  assert.equal(s.timers.size, 1);
  assert.ok(!JSON.stringify(s.shown).includes('fixture'));

  const named = await start();
  named.fire('credentialsrequired', { types: ['username', 'password'] });
  assert.deepEqual(named.last(), { phase: 'signin', username: true });
});

test('every end has its own honest reason', async () => {
  for (const [reason, run] of [
    ['unreachable', s => { s.fire('disconnect', { clean: false }); }],
    ['refused', s => { s.fire('securityfailure', { status: 1, reason: 'server text' }); s.fire('disconnect', { clean: false }); }],
    // noVNC calls it clean when the server or the network ends a session.
    ['closed', s => { s.fire('connect'); s.fire('disconnect', { clean: true }); }],
    ['failed', s => { s.fire('connect'); s.fire('disconnect', { clean: false }); }],
    ['failed', s => { s.fire('connect'); s.session.fail(); s.fire('disconnect', { clean: true }); }],
    ['timeout', s => { s.expire(); s.fire('disconnect', { clean: true }); }],
    ['unsupported', s => { s.fire('credentialsrequired', { types: ['username', 'password', 'target'] }); s.fire('disconnect', { clean: true }); }],
    ['unsupported', s => { s.fire('serververification', { type: 'RSA' }); s.fire('disconnect', { clean: true }); }],
    ['user', s => { s.fire('credentialsrequired', { types: ['password'] }); s.session.disconnect(); s.fire('disconnect', { clean: true }); }],
  ]) {
    const s = await start();
    run(s);
    assert.deepEqual(s.last(), { phase: 'ended', reason });
    assert.equal(s.timers.size, 0, reason);
    // The end is final: nothing reconnects or changes the reason.
    const { length } = s.shown;
    s.session.disconnect();
    s.session.fail();
    s.fire('disconnect', { clean: true });
    assert.equal(s.shown.length, length, reason);
    assert.ok(!JSON.stringify(s.shown).includes('server text'));
  }
});

test('waiting is limited before and after the sign-in', async () => {
  const s = await start();
  assert.deepEqual([...s.timers.values()].map(({ ms }) => ms), [s.ANSWER_SECONDS * 1000]);
  s.fire('credentialsrequired', { types: ['password'] });
  s.session.signIn({ password: 'fixture' });
  s.expire();
  assert.deepEqual(s.last(), { phase: 'disconnecting' });
  s.fire('disconnect', { clean: true });
  assert.deepEqual(s.last(), { phase: 'ended', reason: 'timeout' });
});

test('noVNC failing to start or to stop still ends the session', async () => {
  const broken = await start({ broken: true });
  assert.deepEqual(broken.last(), { phase: 'ended', reason: 'failed' });
  assert.equal(broken.timers.size, 0);

  const s = await start();
  s.rfb.disconnect = () => { throw new Error('fake'); };
  s.session.disconnect();
  assert.deepEqual(s.last(), { phase: 'ended', reason: 'user' });
});
