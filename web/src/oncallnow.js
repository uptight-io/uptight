'use strict';

// The "On call now: <who> (<rotation>)" line on the Dashboard and the
// Incidents page: one entry per rotation with someone on call, the first
// three, then "+N more" linking to the On-call page.

const { ApiError } = require('./api');

const SHOWN = 3;

// oncallNow picks, in API order (by rotation name), the rotations whose
// current shift names a channel: shown holds at most three, more counts the
// rest. A rotation with no shift has current.channel "" and is left out.
// When the rotations are not running (the API's not_running: central's
// edition pages nobody from them) it is null and the line is hidden.
function oncallNow(items) {
  if ((Array.isArray(items) ? items : []).some(r => r && typeof r === 'object'
    && typeof r.not_running === 'string' && r.not_running !== '')) return null;
  const all = (Array.isArray(items) ? items : [])
    .filter(r => r && typeof r === 'object' && typeof r.name === 'string' && r.name !== ''
      && r.current && typeof r.current === 'object' && typeof r.current.channel === 'string' && r.current.channel !== '')
    .map(r => ({ who: r.current.channel, rotation: r.name }));
  return { shown: all.slice(0, SHOWN), more: Math.max(0, all.length - SHOWN) };
}

// loadOncallNow fetches GET /api/v1/oncall for the line. Any API failure
// (an older central answers 404; central may be down) gives null: the page
// shows no line and still renders.
async function loadOncallNow(api, actor) {
  try {
    const { data } = await api.request('GET', '/api/v1/oncall', { actor });
    return oncallNow(data && data.items);
  } catch (err) {
    if (err instanceof ApiError) return null;
    throw err;
  }
}

module.exports = { SHOWN, oncallNow, loadOncallNow };
