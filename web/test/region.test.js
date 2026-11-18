'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

// A tiny fake DOM: elements with attributes, and roots that answer the
// selectors region.mjs uses. Setting innerHTML throws, so any use fails.
function el(attrs = {}) {
  const a = new Map(Object.entries(attrs));
  const node = {
    value: '',
    textContent: '',
    getAttribute: name => (a.has(name) ? a.get(name) : null),
    setAttribute: (name, v) => a.set(name, String(v)),
    hasAttribute: name => a.has(name),
    getAttributeNames: () => [...a.keys()],
  };
  Object.defineProperty(node, 'innerHTML', {
    get() { return ''; },
    set() { throw new Error('innerHTML must not be used'); },
  });
  return node;
}

function root(children) {
  const matches = sel => {
    let m = /^\[([a-z-]+)\]$/.exec(sel);
    if (m) return children.filter(c => c.hasAttribute(m[1]));
    m = /^\[name="([^"]+)"\]$/.exec(sel);
    if (m) return children.filter(c => c.getAttribute('name') === m[1]);
    throw new Error(`unexpected selector ${sel}`);
  };
  return {
    querySelectorAll: sel => matches(sel),
    querySelector: sel => matches(sel)[0] || null,
  };
}

const load = () => import('../assets/js/region.mjs');

test('initRegion restores toggled collapse state', async () => {
  const { initRegion, collapseOpen } = await load();
  const a = el({ 'data-collapse': 'grp-a', 'data-default': 'hide' });
  const b = el({ 'data-collapse': 'grp-b', 'data-default': 'show' });
  const c = el({ 'data-collapse': 'grp-c', 'data-default': 'hide' });
  const state = new Map([['grp-a', true], ['grp-b', false]]);
  initRegion(root([a, b, c]), state);
  assert.equal(a.getAttribute('data-default'), 'show');
  assert.equal(b.getAttribute('data-default'), 'hide');
  assert.equal(c.getAttribute('data-default'), 'hide');
  assert.equal(collapseOpen(a, state), true);
  assert.equal(collapseOpen(c, state), false);
});

test('toggleCollapse flips from the server default', async () => {
  const { toggleCollapse } = await load();
  const state = new Map();
  const x = el({ 'data-collapse': 'grp-x', 'data-default': 'hide' });
  toggleCollapse(state, x);
  assert.equal(state.get('grp-x'), true);
  toggleCollapse(state, x);
  assert.equal(state.get('grp-x'), false);

  const shown = el({ 'data-collapse': 'grp-y', 'data-default': 'show' });
  toggleCollapse(state, shown);
  assert.equal(state.get('grp-y'), false);
});

test('fillFromTrigger sets values and text only', async () => {
  const { fillFromTrigger } = await load();
  const kind = el({ name: 'kind' });
  const target = el({ name: 'target' });
  const label = el({ 'data-fill-label': '' });
  const panel = root([kind, target, label]);

  const trigger = el({
    'data-open-panel': 'mute-panel',
    'data-fill-kind': 'server',
    'data-fill-target': 'a1',
    'data-fill-label': '<img src=x>',
    'data-fill-missing': 'skipped',
  });
  fillFromTrigger(trigger, panel);
  assert.equal(kind.value, 'server');
  assert.equal(target.value, 'a1');
  assert.equal(label.textContent, '<img src=x>');
  assert.equal(label.value, '');

  fillFromTrigger(el({ 'data-fill-target': 'a3' }), panel);
  assert.equal(target.value, 'a3');
  assert.equal(kind.value, 'server');
  assert.equal(label.textContent, '<img src=x>');
});

test('shouldPoll skips while editing', async () => {
  const { shouldPoll } = await load();
  const idle = { hidden: false, panelOpen: false, focusedInLive: false, dirty: false };
  assert.equal(shouldPoll(idle), true);
  for (const key of Object.keys(idle)) {
    assert.equal(shouldPoll({ ...idle, [key]: true }), false, key);
  }
});

test('fillFromTrigger shows the tag selector for tag mutes only', async () => {
  const { fillFromTrigger } = await load();
  const kind = el({ name: 'kind' });
  const tags = el({ 'data-only-kind': 'tag' });
  tags.hidden = true;
  const panel = root([kind, tags]);

  fillFromTrigger(el({ 'data-fill-kind': 'tag', 'data-fill-target': '' }), panel);
  assert.equal(tags.hidden, false);
  fillFromTrigger(el({ 'data-fill-kind': 'check', 'data-fill-target': 'www' }), panel);
  assert.equal(tags.hidden, true);
});

test('refreshToken updates the meta tag and every _csrf input', async () => {
  const { refreshToken } = await load();
  const meta = el({ name: 'csrf-token', content: 'old' });
  const inputs = [el({ name: '_csrf' }), el({ name: '_csrf' })];
  inputs.forEach(i => { i.value = 'old'; });
  const doc = {
    querySelector: sel => {
      assert.equal(sel, 'meta[name="csrf-token"]');
      return meta;
    },
    querySelectorAll: sel => {
      assert.equal(sel, 'input[name="_csrf"]');
      return inputs;
    },
  };
  refreshToken(doc, 'fresh');
  assert.equal(meta.getAttribute('content'), 'fresh');
  assert.deepEqual(inputs.map(i => i.value), ['fresh', 'fresh']);

  refreshToken(doc, '');
  refreshToken(doc, null);
  assert.equal(meta.getAttribute('content'), 'fresh', 'an empty token changes nothing');
});

test('runNowNext polls, times out once, slows down and gives up', async () => {
  const { runNowNext } = await load();
  const giveUp = 100;
  assert.equal(runNowNext({ connected: false, now: 0, deadline: 10, giveUp }), 'stop');
  assert.equal(runNowNext({ connected: true, now: 10, deadline: 10, giveUp, timedOut: false }), 'timeout');
  assert.equal(runNowNext({ connected: true, now: 9, deadline: 10, giveUp }), 'poll');
  assert.equal(runNowNext({ connected: true, now: 50, deadline: 10, giveUp, timedOut: true }), 'slow');
  assert.equal(runNowNext({ connected: true, now: 100, deadline: 10, giveUp, timedOut: true }), 'stop', 'the give-up cap');
  assert.equal(runNowNext({ connected: false, now: 50, deadline: 10, giveUp, timedOut: true }), 'stop');
});
