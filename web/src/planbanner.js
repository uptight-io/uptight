'use strict';

// The license strip at the top of every page, read from the summary's
// edition (GET /api/v1/summary .edition): the host count over the license's
// host limit, and the license notice (a license in its grace period, one
// that has expired, or a key a paid build could not use). An older central
// has no edition and shows nothing. The host limit is soft: the text says
// monitoring and alerting continue, because they do. An expired license is
// not: its paid features are off, so its strip is red and stays. Only
// admins see the strips: they are the ones who retire agents (agent.manage)
// and install a license.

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

// planBanners returns the strips to show, each { level: warning|danger,
// text, servers: [before, after] (text around a link to Servers, or null),
// dismissKey (null when it cannot be dismissed; a dismissed strip stays
// hidden in that browser for 7 days, see assets/js/ui.mjs) }. can is
// res.locals.can; a user who may not manage agents gets none. Without can
// (and against a central without /me, whose can allows everything) every
// strip shows.
function planBanners(summary, can) {
  if (typeof can === 'function' && !can('agent.manage')) return [];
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
    // Only a paid build sends a notice. A paid edition with one is in its
    // grace period; a Community one with the license's dates has expired
    // (its paid features are off); any other Community one has no usable
    // key, so its paid features are off too.
    const paid = typeof ed.edition === 'string' && ed.edition !== 'community';
    const expired = !paid && typeof ed.expires === 'string' && ed.expires !== '';
    if (expired) {
      out.push({
        level: 'danger', text: `License: ${ed.notice}. Paid features are off, escalation and on-call paging included.`,
        servers: null, dismissKey: null,
      });
    } else {
      out.push({ level: 'warning', text: `License: ${ed.notice}.`, servers: null, dismissKey: `notice:${ed.notice}` });
    }
  }
  return out;
}

module.exports = { planBanners };
