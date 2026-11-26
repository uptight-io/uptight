'use strict';

// The licence strip at the top of every page, read from the summary's
// edition (GET /api/v1/summary .edition): the host count over the licence's
// host limit, and the licence notice (a licence in its grace period, or a
// key a paid build could not use). An older central has no edition and
// shows nothing. The host limit is soft: the text says monitoring and
// alerting continue, because they do.

const TIERS = { team: 'Team', business: 'Business', enterprise: 'Enterprise' };

function day(iso) {
  const d = new Date(typeof iso === 'string' ? iso : NaN);
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(0, 10);
}

function planName(ed) {
  const name = TIERS[ed.edition] || 'paid';
  return ed.plan === 'pro' ? `${name} (legacy Pro)` : name;
}

function count(n) {
  return `${n} host${n === 1 ? '' : 's'}`;
}

// planBanners returns the strips to show, each { level: info|warning|danger,
// text, servers: [before, after] (text around a link to Servers, or null),
// dismissKey (null when it cannot be dismissed; a dismissed strip stays
// hidden in that browser for 7 days, see assets/js/ui.mjs) }.
function planBanners(summary) {
  const ed = summary && typeof summary === 'object' ? summary.edition : null;
  if (!ed || typeof ed !== 'object') return [];
  const out = [];
  const h = ed.hosts && typeof ed.hosts === 'object' ? ed.hosts : null;
  if (h && (h.state === 'over' || h.state === 'grace_ended')
    && Number.isSafeInteger(h.hosts) && Number.isSafeInteger(h.max_hosts)) {
    const ends = day(h.grace_ends);
    const text = `This installation monitors ${count(h.hosts)}; your ${planName(ed)} plan covers ${h.max_hosts}. Monitoring and alerting continue.`;
    if (h.state === 'over') {
      out.push({
        level: 'warning', text,
        servers: ['Retire unused agents on ', ends ? `, or upgrade before ${ends}.` : ', or upgrade your plan.'],
        dismissKey: `hosts-over:${day(h.over_since)}`,
      });
    } else {
      out.push({
        level: 'danger', text: ends ? `${text} The grace period ended on ${ends}:` : `${text} The grace period has ended:`,
        servers: ['retire unused agents on ', ' or upgrade your plan.'],
        dismissKey: null,
      });
    }
  }
  if (typeof ed.notice === 'string' && ed.notice) {
    const paid = typeof ed.edition === 'string' && ed.edition !== 'community';
    out.push({
      level: paid ? 'warning' : 'info', text: `Licence: ${ed.notice}.`, servers: null,
      dismissKey: `notice:${ed.notice}`,
    });
  }
  return out;
}

module.exports = { planBanners };
