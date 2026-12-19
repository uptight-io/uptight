'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const view = require('../src/view');
const { slotBuckets, incidentMarkers } = require('../src/history');
const { httpTimingCharts, niceBytesCeil } = require('../src/httptiming');

const HOUR = 3600000;
const NOW = Date.parse('2026-11-10T14:25:00Z');
const hourStart = Math.floor(NOW / HOUR) * HOUR;

test('view.httpTimingLine formats phase timings and download size', () => {
  assert.equal(view.httpTimingLine(null), '');
  assert.equal(view.httpTimingLine({}), '');
  assert.equal(
    view.httpTimingLine({ dns_ms: 5, connect_ms: 8, tls_ms: 12, wait_ms: 24, download_ms: 6, bytes: 4096 }),
    'DNS 5 ms · connect 8 ms · TLS 12 ms · wait 24 ms · download 6 ms · size 4.0 KiB',
  );
  assert.equal(
    view.httpTimingLine({ dns_ms: -1, connect_ms: 1200, tls_ms: 0, wait_ms: 50, download_ms: 0, bytes: 0 }),
    'connect 1.2 s · TLS 0 ms · wait 50 ms · download 0 ms · size 0 B',
  );
});

test('niceBytesCeil chooses clean byte and binary IEC boundaries', () => {
  assert.equal(niceBytesCeil(0), 1024);
  assert.equal(niceBytesCeil(300), 500);
  assert.equal(niceBytesCeil(1500), 2048);
  assert.equal(niceBytesCeil(2500 * 1024), 2.5 * 1024 * 1024);
});

test('httpTimingCharts returns null without phase or byte data and builds stacked bars and size line when present', () => {
  const plainBuckets = [{ t: new Date(hourStart).toISOString(), total: 10, up: 10, warning: 0, down: 0, avg_ms: 50, min_ms: 20, max_ms: 80 }];
  const sbPlain = slotBuckets(plainBuckets, '24h', NOW);
  const markers = incidentMarkers({ incidents: [], overlapping: 0, sb: sbPlain, nowMs: NOW, checkName: 'api' });
  assert.equal(httpTimingCharts({ sb: sbPlain, buckets: plainBuckets, markers, checkName: 'api', range: '24h' }), null);

  const buckets = [
    {
      t: new Date(hourStart - HOUR).toISOString(),
      total: 10, up: 10, warning: 0, down: 0, avg_ms: 100, min_ms: 80, max_ms: 120,
      avg_dns_ms: 10, avg_connect_ms: 20, avg_tls_ms: 30, avg_wait_ms: 30, avg_download_ms: 10, avg_bytes: 2048,
    },
    {
      t: new Date(hourStart).toISOString(),
      total: 10, up: 10, warning: 0, down: 0, avg_ms: 150, min_ms: 120, max_ms: 200,
      avg_dns_ms: 5, avg_connect_ms: 15, avg_tls_ms: 25, avg_wait_ms: 85, avg_download_ms: 20, avg_bytes: 4096,
    },
  ];
  const sb = slotBuckets(buckets, '24h', NOW);
  const chart = httpTimingCharts({ sb, buckets, markers, checkName: 'api', range: '24h' });
  assert.ok(chart);
  assert.ok(chart.phases);
  assert.ok(chart.size);
  assert.equal(chart.phases.bars.length, 10);
  // Every stacked rect stays inside PLOT [8, 136].
  for (const b of chart.phases.bars) {
    assert.ok(b.y >= 8 && b.y + b.height <= 136.01, JSON.stringify(b));
  }
  assert.ok(chart.phases.slots[0].title.includes('DNS 10 ms · connect 20 ms · TLS 30 ms · wait 30 ms · download 10 ms'));
  assert.equal(chart.size.paths.length, 1);
  assert.equal(chart.size.dots.length, 0);
  assert.ok(chart.size.slots[1].title.includes('avg 4.0 KiB'));
});
