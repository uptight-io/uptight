'use strict';

// Page tests of a check's History tab (svg status bar, legend, summary line,
// response-time chart, incident markers) and of Recent results filtered to a
// time window.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');

const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.now();
const hourStart = Math.floor(NOW / HOUR) * HOUR;
const iso = ms => new Date(ms).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function detail(o = {}) {
  const check = {
    name: 'portal', type: 'http', env: 'prod', severity: 'critical', status: 'up', since: iso(NOW - 60000),
    message: 'ok', open_incident_id: null, id: 1, owner: 'git', source: 'config', agent_id: '', host: '',
    file: 'checks/portal.yaml', tags: {}, services: [], interval_ms: 60000, last_result_at: iso(NOW - 60000),
    acked: false, held: false, muted: false, ...(o.check || {}),
  };
  return {
    retired_at: null,
    definition_yaml: 'name: portal\n',
    ownership: { owner: 'git', file: 'checks/portal.yaml', revision: 'a81cbed0123', editable: false, version: 0 },
    settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 },
    routing: { rules: [], channels: [], remind_every_ms: 0 },
    services: [],
    open_incident_id: null,
    mutes: [],
    ...o,
    check,
  };
}

function history(range, buckets, o = {}) {
  return {
    range,
    step: range === '30d' || range === '90d' ? '24h' : '1h',
    from: iso(NOW - DAY),
    to: iso(NOW),
    buckets,
    latency: true,
    monitored_since: iso(NOW - 30 * DAY),
    retired_at: null,
    raw_since: iso(NOW - 30 * DAY),
    summary: { total: 0, up: 0, warning: 0, down: 0, unknown: 0, avg_ms: null, max_ms: null, p95_ms: 820, incidents_opened: 0 },
    incidents: [],
    incidents_overlapping: 0,
    ...o,
  };
}

function bucket(t, o = {}) {
  return { t: iso(t), total: 1, up: 1, warning: 0, down: 0, avg_ms: 100, min_ms: 100, max_ms: 100, ...o };
}

// checkApi returns fake API routes for the check whose API path segment is
// seg, answering from state s.
function checkApi(seg, s) {
  const base = `/api/v1/checks/${seg}`;
  return {
    [`GET ${base}`]: () => [200, s.detail],
    [`GET ${base}/results`]: req => {
      const q = new URL(req.url, 'http://x').searchParams;
      if (q.get('limit') === '1') return [200, { items: s.results.slice(0, 1), next_cursor: null }];
      return [200, { items: s.results, next_cursor: s.nextCursor }];
    },
    [`GET ${base}/history`]: req => {
      const range = new URL(req.url, 'http://x').searchParams.get('range');
      return [200, s.history ? s.history(range) : history(range, s.buckets)];
    },
    [`GET ${base}/incidents`]: () => [200, { items: [], next_cursor: null }],
  };
}

async function withApp(t, state = {}, extra = {}) {
  const s = { detail: detail(), results: [], nextCursor: null, buckets: [], history: null, ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    ...checkApi('portal', s),
    ...extra,
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  return { status: res.status, body: await res.text() };
}

// closeOf returns the index just after the </div> that closes the <div>
// starting at from.
function closeOf(body, from) {
  const re = /<div[\s>]|<\/div>/g;
  re.lastIndex = from;
  let depth = 0;
  for (let m = re.exec(body); m; m = re.exec(body)) {
    depth += m[0] === '</div>' ? -1 : 1;
    if (depth === 0) return re.lastIndex;
  }
  return -1;
}

// section returns the HTML of the <div id="<id>"> element.
function section(body, id) {
  const start = body.indexOf(`<div id="${id}"`);
  assert.ok(start >= 0, `#${id} present`);
  const end = closeOf(body, start);
  assert.ok(end > start, `#${id} closes`);
  return body.slice(start, end);
}

function tabLink(body, id) {
  const m = new RegExp(`<a href="#${id}"[^>]*>`).exec(body);
  assert.ok(m, `tab link #${id}`);
  return m[0];
}

function lastCall(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path).at(-1);
}

const cells = hist => hist.match(/<rect class="uptight-hbar-[a-z]/g) || [];

test('history tab draws the svg status bar and legend', async t => {
  const { app } = await withApp(t, { buckets: [bucket(hourStart, { total: 3, up: 2, down: 1 }), bucket(hourStart - HOUR)] });
  const { status, body } = await get(app, '/checks/portal?range=24h');
  assert.equal(status, 200);
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('<svg class="uptight-hbar"'), hist);
  assert.ok(hist.includes('viewBox="0 0 720 54"'), hist);
  assert.equal(cells(hist).length, 24);
  assert.ok(hist.includes('<title id="hbar-t">Status per hour, last 24h</title>'), hist);
  const legend = hist.indexOf('<p class="help-text uptight-hbar-legend">');
  assert.ok(legend > 0, hist);
  for (const s of [' up ', ' degraded ', ' down ', ' no data / unknown ', ' not monitored', 'click a bar to see its results']) {
    assert.ok(hist.slice(legend).includes(s), s);
  }
  const svgEnd = hist.indexOf('</svg></div>');
  assert.ok(svgEnd > 0 && svgEnd < legend, 'legend after the scroll-x');
  assert.ok(!hist.includes('<span class="hist wide">'));
  const rects = hist.match(/(<a href="[^"]*">)?<rect class="uptight-hbar-[a-z]"/g);
  const lastCell = rects.at(-1);
  assert.ok(lastCell.includes('class="uptight-hbar-d"'), lastCell);
  assert.ok(lastCell.startsWith('<a href="/checks/portal?range=24h&amp;from='), lastCell);
  assert.ok(rects.at(-2).includes('uptight-hbar-o'), rects.at(-2));

  const month = section((await get(app, '/checks/portal?range=30d')).body, 'tab-history');
  assert.ok(month.includes('Status per day, last 30d</title>'), month);
  assert.equal(cells(month).length, 30);
});

test('history tab summary line', async t => {
  const { app, state } = await withApp(t, {
    buckets: [
      bucket(hourStart, { total: 500, up: 494, warning: 5, down: 1, avg_ms: 680, max_ms: 17200 }),
      bucket(hourStart - HOUR, { total: 500, up: 500, avg_ms: 600, max_ms: 900 }),
    ],
    history: range => history(range, state.buckets, { summary: { ...history(range, []).summary, p95_ms: 820, incidents_opened: 2 } }),
  });
  let hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<p data-history-summary>99.4% up · 0.5% degraded · 0.1% down · avg 640 ms · p95 820 ms · max 17.2 s · 2 incidents · last 24h</p>'), hist);

  state.buckets = [];
  state.history = null;
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<p data-history-summary>No data · last 24h</p>'), hist);

  state.detail = detail({ check: { type: 'disk' } });
  state.buckets = [bucket(hourStart, { avg_ms: 0, min_ms: 0, max_ms: 0 })];
  state.history = range => history(range, state.buckets, { latency: false });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<p data-history-summary>100% up · last 24h</p>'), hist);
  assert.ok(!hist.includes('avg'), hist);
});

test('older central keeps the history tab working', async t => {
  const { app, state } = await withApp(t, {
    buckets: [bucket(hourStart, { total: 2, up: 2, avg_ms: 200, max_ms: 300 })],
    history: range => ({ range, step: '1h', buckets: state.buckets }),
  });
  let res = await get(app, '/checks/portal?range=24h');
  assert.equal(res.status, 200);
  let hist = section(res.body, 'tab-history');
  assert.ok(hist.includes('<p data-history-summary>100% up · avg 200 ms · max 300 ms · last 24h</p>'), hist);
  assert.ok(!hist.includes('p95'), hist);
  assert.ok(!/<a href="[^"]*"><rect class="uptight-hbar-/.test(hist), 'no cell links');
  assert.ok(!hist.includes('click a bar to see its results'), hist);
  assert.equal(cells(hist).length, 24);

  // The older central's /results ignores the window and answers the newest.
  state.results = [{ time: iso(NOW - 60000), status: 'up', latency_ms: 1, message: 'newest', steps: [] }];
  const from = iso(hourStart - 5 * HOUR);
  const to = iso(hourStart - 4 * HOUR);
  res = await get(app, `/checks/portal?range=24h&from=${from}&to=${to}`);
  const results = section(res.body, 'tab-results');
  assert.ok(results.includes('data-results-window-unsupported'), results);
  assert.ok(!results.includes('Showing results'), results);
  assert.ok(results.includes('newest'), results);
});

test('results window line and clear link', async t => {
  const { api, app, state } = await withApp(t, { nextCursor: '2026-11-10T14:30:00Z' });
  const path = '/checks/portal?range=24h&from=2026-11-10T14:00:00Z&to=2026-11-10T15:00:00Z';
  let { body } = await get(app, path);
  const call = api.calls.filter(c => c.path === '/api/v1/checks/portal/results' && c.query.get('limit') === '20').at(-1);
  assert.equal(call.query.get('from'), '2026-11-10T14:00:00.000Z');
  assert.equal(call.query.get('to'), '2026-11-10T15:00:00.000Z');
  assert.ok(api.calls.some(c => c.path === '/api/v1/checks/portal/results' && c.query.get('limit') === '1'), 'latest fetched separately');
  assert.ok(tabLink(body, 'tab-results').includes('class="active"'));
  assert.ok(!tabLink(body, 'tab-history').includes('class="active"'));
  let results = section(body, 'tab-results');
  assert.ok(results.includes('<p class="help-text" data-results-window>Showing results 2026-11-10 14:00–15:00 UTC · <a href="/checks/portal?range=24h&amp;tab=results">clear</a></p>'), results);
  assert.ok(results.includes('No results in this window.'), results);
  const older = /<a href="([^"]*)">Older results<\/a>/.exec(results);
  assert.ok(older, results);
  assert.ok(older[1].includes('from=2026-11-10T14') && older[1].includes('to=2026-11-10T15') && older[1].includes('before='), older[1]);

  state.results = [{ time: '2026-11-10T14:10:00Z', status: 'up', latency_ms: 1, message: 'in window', steps: [] }];
  results = section((await get(app, path)).body, 'tab-results');
  assert.ok(results.includes('in window'), results);
  assert.ok(!results.includes('No results'), results);
  assert.ok(!results.includes('data-results-window-unsupported'), results);

  state.results = [];
  ({ body } = await get(app, '/checks/portal?range=24h&from=2026-11-10T15:00:00Z&to=2026-11-10T14:00:00Z'));
  const rev = api.calls.filter(c => c.path === '/api/v1/checks/portal/results' && c.query.get('limit') === '20').at(-1);
  assert.equal(rev.query.get('from'), null);
  assert.equal(rev.query.get('to'), null);
  results = section(body, 'tab-results');
  assert.ok(!results.includes('Showing results'), results);
  assert.ok(results.includes('<p>No results.</p>'), results);
  assert.ok(tabLink(body, 'tab-history').includes('class="active"'), 'an invalid window falls back to range');

  ({ body } = await get(app, `${path}&tab=incidents`));
  assert.ok(tabLink(body, 'tab-incidents').includes('class="active"'));
  ({ body } = await get(app, '/checks/portal?tab=bogus'));
  assert.ok(tabLink(body, 'tab-latest').includes('class="active"'));

  for (const p of [path, `${path}&tab=results`]) {
    ({ body } = await get(app, p));
    const hist = section(body, 'tab-history');
    const m = /<a href="([^"]*)">7d<\/a>/.exec(hist);
    assert.ok(m, hist);
    assert.equal(m[1], '/checks/portal?range=7d');
    const seven = await get(app, m[1]);
    assert.ok(tabLink(seven.body, 'tab-history').includes('class="active"'));
  }
});

test('windowed results escape the message', async t => {
  const evil = '</td><script>alert(1)</script>';
  const { app } = await withApp(t, {
    results: [{ time: '2026-11-10T14:10:00Z', status: 'down', latency_ms: 1, message: evil, steps: [] }],
  });
  const { body } = await get(app, '/checks/portal?range=24h&from=2026-11-10T14:00:00Z&to=2026-11-10T15:00:00Z');
  const results = section(body, 'tab-results');
  assert.ok(results.includes('Showing results'), results);
  assert.ok(results.includes('&lt;/td&gt;&lt;script&gt;alert(1)&lt;/script&gt;'), results);
  assert.ok(!body.includes('<script>alert'));
});

test('status bar escapes the check name in hrefs', async t => {
  const name = 'a"><script>x</script>';
  const seg = 'a%22%3E%3Cscript%3Ex%3C%2Fscript%3E';
  assert.equal(encodeURIComponent(name), seg);
  const s = { detail: detail({ check: { name } }), results: [], nextCursor: null, buckets: [bucket(hourStart), bucket(hourStart - 3 * HOUR)], history: null };
  const { app } = await withApp(t, {}, checkApi(seg, s));
  const { status, body } = await get(app, `/checks/${seg}?range=24h`);
  assert.equal(status, 200);
  const hist = section(body, 'tab-history');
  assert.ok(!hist.includes('<script>x'), hist);
  const hrefs = [...hist.matchAll(/<a href="([^"]*)"><rect class="uptight-hbar-/g)].map(m => m[1]);
  assert.ok(hrefs.length >= 2, hist);
  for (const h of hrefs) assert.ok(h.startsWith(`/checks/${seg}?range=`), h);
});

test('history tab has no script, handler or style', async t => {
  const { app } = await withApp(t, {
    buckets: [bucket(hourStart, { down: 1, up: 0 }), bucket(hourStart - HOUR, { warning: 1, up: 0 })],
    results: [{ time: '2026-11-10T14:10:00Z', status: 'up', latency_ms: 1, message: 'ok', steps: [] }],
  });
  for (const p of ['/checks/portal?range=24h', '/checks/portal?range=7d', '/checks/portal?range=24h&from=2026-11-10T14:00:00Z&to=2026-11-10T15:00:00Z']) {
    const { body } = await get(app, p);
    for (const id of ['tab-history', 'tab-results']) {
      const html = section(body, id);
      assert.ok(!/<script|\son\w+=|\sstyle=/i.test(html), `${p} ${id}`);
    }
  }
});

const incMarkers = hist => hist.match(/<a href="[^"]*"><rect class="uptight-inc uptight-inc-[a-z]+"/g) || [];

test('incident markers render on the bar and the chart', async t => {
  const one = { id: 12, level: 'down', peak_level: 'down', opened_at: iso(NOW - HOUR), resolved_at: iso(NOW - 30 * 60000), acked_by: 'alice' };
  const { app, state } = await withApp(t, {
    buckets: [bucket(hourStart), bucket(hourStart - HOUR)],
    history: range => history(range, state.buckets, { incidents: state.incidents, incidents_overlapping: state.overlapping }),
    incidents: [one],
    overlapping: 1,
  });
  let hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.equal(hist.split('<a href="/incidents/12"><rect class="uptight-inc uptight-inc-down"').length - 1, 2, hist);
  assert.ok(hist.includes('<title>Incident #12 · down · '), hist);
  assert.ok(hist.includes(' · acked by alice</title>'), hist);
  assert.ok(hist.includes('class="uptight-inc-span-down"'), hist);
  const legend = hist.slice(hist.indexOf('<p class="help-text uptight-hbar-legend">'));
  assert.ok(legend.includes('<i class="uptight-key uptight-key-inc"></i> incident'), legend);
  assert.ok(!hist.includes('data-incidents-more'), hist);
  // The bar's lane is drawn before its cells.
  const bar = hist.slice(hist.indexOf('<svg class="uptight-hbar"'));
  assert.ok(bar.indexOf('uptight-inc uptight-inc-down') < bar.indexOf('<rect class="uptight-hbar-'), bar);

  state.overlapping = 80;
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes(' · <a href="/incidents?state=all&amp;check=portal" data-incidents-more>+79 more incidents</a>'), hist);

  state.overlapping = 1;
  state.incidents = [{ ...one, level: 'warning', peak_level: 'down' }];
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.equal(incMarkers(hist).length, 2);
  assert.ok(incMarkers(hist).every(m => m.endsWith('uptight-inc-down"')), hist);
  assert.ok(hist.includes('<title>Incident #12 · down (now degraded) · '), hist);

  // Ids that are not safe integers are never printed.
  state.incidents = [{ ...one, id: '12"><script>x</script>' }, { ...one, id: 1.5 }];
  state.overlapping = 0;
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.equal(incMarkers(hist).length, 0, hist);
  assert.ok(!hist.includes('<script>x'), hist);

  // An older central sends no incidents: no markers, no crash.
  state.history = range => ({ range, step: '1h', buckets: state.buckets });
  const res = await get(app, '/checks/portal?range=24h');
  assert.equal(res.status, 200);
  assert.equal(incMarkers(section(res.body, 'tab-history')).length, 0);
});

test('response-time chart for latency checks only', async t => {
  const { app, state } = await withApp(t, { buckets: [bucket(hourStart, { avg_ms: 200, min_ms: 100, max_ms: 300 }), bucket(hourStart - HOUR)] });
  let hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<section class="uptight-latency" aria-labelledby="latency-h"><h3 id="latency-h">Response time</h3>'), hist);
  assert.ok(hist.includes('class="uptight-lat-avg"'), hist);
  assert.ok(hist.includes('<title id="latency-t">Response time of portal, last 24h</title>'), hist);
  assert.ok(hist.includes('viewBox="0 0 720 160"'), hist);
  assert.ok(hist.includes('Line: average per hour · band: min to max'), hist);

  state.detail = detail({ check: { type: 'pm2', agent_id: 'a1' } });
  state.history = range => history(range, state.buckets, { latency: false });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(!hist.includes('uptight-latency'), hist);

  state.history = range => history(range, state.buckets, { latency: true });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('uptight-latency'), 'pm2 with a health URL');

  state.detail = detail({ check: { type: 'disk', agent_id: 'a1' }, disk_spec: null });
  state.history = range => history(range, state.buckets, { latency: false });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(!hist.includes('uptight-latency'), hist);
  assert.ok(hist.includes('uptight-usage'), hist);

  // An older central: the type list decides.
  state.history = range => ({ range, step: '1h', buckets: state.buckets });
  state.detail = detail({ check: { type: 'tcp' } });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('uptight-latency'), 'older central, tcp');
  state.detail = detail({ check: { type: 'pm2', agent_id: 'a1' } });
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(!hist.includes('uptight-latency'), 'older central, pm2');

  // No response times in the range.
  state.detail = detail();
  state.history = null;
  state.buckets = [];
  hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<p class="help-text">No response times in this range</p>'), hist);
  assert.ok(!hist.includes('uptight-latency-chart'), hist);
});

test('the chart sits above the status bar and both share the geometry', async t => {
  const { app } = await withApp(t, { buckets: [bucket(hourStart), bucket(hourStart - HOUR)] });
  const hist = section((await get(app, '/checks/portal?range=7d')).body, 'tab-history');
  const lat = hist.indexOf('uptight-latency');
  assert.ok(lat >= 0 && lat < hist.indexOf('<svg class="uptight-hbar"'), hist);
  const boxes = [...hist.matchAll(/<svg class="(uptight-latency-chart|uptight-hbar)"[^>]*viewBox="0 0 (\d+) \d+"/g)];
  assert.equal(boxes.length, 2, hist);
  for (const m of boxes) assert.equal(m[2], '720', m[1]);
});

test('marker titles escape acked_by', async t => {
  const evil = '</title><script>alert(1)</script>';
  const { app } = await withApp(t, {
    buckets: [bucket(hourStart)],
    history: range => history(range, [bucket(hourStart)], {
      incidents: [{ id: 12, level: 'down', peak_level: 'down', opened_at: iso(NOW - HOUR), resolved_at: null, acked_by: evil }],
      incidents_overlapping: 1,
    }),
  });
  const { body } = await get(app, '/checks/portal?range=24h');
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('acked by &lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;'), hist);
  assert.ok(!body.includes('<script>alert'));
});

test('latency chart escapes the check name', async t => {
  const name = 'x</title><script>alert(1)</script>';
  const seg = encodeURIComponent(name);
  const s = {
    detail: detail({ check: { name } }),
    results: [],
    nextCursor: null,
    buckets: [],
    history: range => history(range, [bucket(hourStart), bucket(hourStart - HOUR)], { incidents: [], incidents_overlapping: 3 }),
  };
  const { app } = await withApp(t, {}, checkApi(seg, s));
  const { status, body } = await get(app, `/checks/${seg}?range=24h`);
  assert.equal(status, 200);
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('<title id="latency-t">Response time of x&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;, last 24h</title>'), hist);
  const more = /<a href="([^"]*)" data-incidents-more>\+3 more incidents<\/a>/.exec(hist);
  assert.ok(more, hist);
  assert.equal(more[1], '/incidents?state=all&amp;check=x%3C%2Ftitle%3E%3Cscript%3Ealert%281%29%3C%2Fscript%3E');
  assert.ok(!body.includes('<script>alert'));
  assert.ok(!/<script|\son\w+=|\sstyle=/i.test(hist), 'no script, handler or style');
});

test('history colours follow the theme', () => {
  const path = require('node:path');
  const fs = require('node:fs');
  const css = path.join(__dirname, '..', 'assets', 'css');
  // A built stylesheet is a theme's colours followed by the shared rules.
  const compile = theme => fs.readFileSync(path.join(css, `theme.${theme}.css`), 'utf8') + fs.readFileSync(path.join(css, 'base.css'), 'utf8');
  const strokeOf = (css, cls) => {
    const rule = new RegExp(`\\.${cls}\\s*\\{([^}]*)\\}`).exec(css);
    assert.ok(rule, `.${cls} rule`);
    const stroke = /stroke:\s*([^;]+)/.exec(rule[1]);
    assert.ok(stroke, `.${cls} stroke`);
    return stroke[1].trim();
  };
  for (const theme of ['light', 'dark']) {
    const css = compile(theme);
    for (const cls of ['uptight-hbar-d', 'uptight-hbar-n', 'uptight-inc-down', 'uptight-inc-warning', 'uptight-lat-avg', 'uptight-lat-band', 'uptight-inc-span-down', 'uptight-key-inc', 'uptight-latency-chart']) {
      assert.ok(css.includes(`.${cls}`), `${theme}: ${cls}`);
    }
    assert.equal(strokeOf(css, 'uptight-lat-avg'), strokeOf(css, 'uptight-usage-used'), theme);
    assert.match(css, /\.uptight-inc-span-down\s*\{[^}]*pointer-events:\s*none/, theme);
  }
});

test('history tab says critical for a resource check', async t => {
  const { app } = await withApp(t, {
    detail: detail({ check: { type: 'memory', owner: 'agent', agent_id: 'a1', host: 'app-01', status: 'down' } }),
    buckets: [bucket(hourStart, { total: 3, up: 2, down: 1 })],
    history: range => history(range, [bucket(hourStart, { total: 3, up: 2, down: 1 })], { latency: false }),
  });
  const hist = section((await get(app, '/checks/portal?range=24h')).body, 'tab-history');
  assert.ok(hist.includes('<i class="uptight-key uptight-key-d"></i> critical'), hist);
  assert.ok(!hist.includes('</i> down <i'), hist);
  assert.ok(hist.includes('· 1 critical'), 'cell title');
  assert.match(hist, /data-history-summary>[^<]*% critical/);
});

test('stacked HTTP phase timings and download size charts render aligned with status bar and theme colours', async t => {
  const b1 = bucket(hourStart - HOUR, {
    avg_ms: 100, min_ms: 80, max_ms: 120,
    avg_dns_ms: 10, avg_connect_ms: 20, avg_tls_ms: 30, avg_wait_ms: 30, avg_download_ms: 10, avg_bytes: 2048,
  });
  const b2 = bucket(hourStart, {
    avg_ms: 150, min_ms: 120, max_ms: 200,
    avg_dns_ms: 5, avg_connect_ms: 15, avg_tls_ms: 25, avg_wait_ms: 85, avg_download_ms: 20, avg_bytes: 4096,
  });
  const name = 'x</title><script>alert(1)</script>';
  const seg = encodeURIComponent(name);
  const s = {
    detail: detail({ check: { name, type: 'http' } }),
    results: [],
    nextCursor: null,
    buckets: [b1, b2],
    history: range => history(range, [b1, b2]),
  };
  const { app } = await withApp(t, {}, checkApi(seg, s));
  const { status, body } = await get(app, `/checks/${seg}?range=24h`);
  assert.equal(status, 200);
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('<section class="uptight-http-timing" aria-labelledby="http-timing-h"><h3 id="http-timing-h">Response phases</h3>'), hist);
  assert.ok(hist.includes('<section class="uptight-http-size" aria-labelledby="http-size-h"><h3 id="http-size-h">Download size</h3>'), hist);
  assert.ok(hist.includes('<title id="http-timing-t">HTTP phase timings of x&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;, last 24h</title>'), hist);
  assert.ok(hist.includes('<title id="http-size-t">Download size of x&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;, last 24h</title>'), hist);
  assert.ok(!body.includes('<script>alert'));
  assert.ok(!/<script|\son\w+=|\sstyle=/i.test(hist), 'no script, handler or style');

  const boxes = [...hist.matchAll(/<svg class="(uptight-latency-chart|uptight-timing-chart|uptight-size-chart|uptight-hbar)"[^>]*viewBox="0 0 (\d+) \d+"/g)];
  assert.equal(boxes.length, 4, hist);
  for (const m of boxes) assert.equal(m[2], '720', m[1]);
  for (const cls of ['uptight-phase-dns', 'uptight-phase-connect', 'uptight-phase-tls', 'uptight-phase-wait', 'uptight-phase-download', 'uptight-size-line']) {
    assert.ok(hist.includes(`class="${cls}"`), cls);
  }
});
