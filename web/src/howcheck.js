'use strict';

// howCheckWorks explains in plain sentences where a check's results come
// from and how they turn into incidents, for the "How this check works" box
// of the check page. d is GET /api/v1/checks/{name}; it returns
// { summary, lines } of plain text (the view escapes it), or null when the
// detail is too thin to say anything.

const view = require('./view');
const checkKinds = require('./checkkinds');

const TYPE_TEXT = {
  http: 'an HTTP request', 'http-flow': 'a multi-step HTTP flow', tcp: 'a TCP connection', ping: 'a ping',
  cert: 'a TLS certificate check', dns: 'a DNS lookup', disk: 'the disk usage', cpu: 'the CPU usage',
  memory: 'the memory usage', io: 'the disk IO usage', pm2: 'a pm2 process', systemd: 'a systemd unit',
  java: 'a Java process', node: 'a Node process', 'agent-http': 'an HTTP request', 'agent-tcp': 'a TCP connection',
};

function every(ms) {
  return Number.isFinite(ms) && ms > 0 ? view.duration(ms) : '';
}

function times(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

// watchedBecause says why a discovered item is watched (CheckDiscovery.reason).
function watchedBecause(disc) {
  switch (disc.reason) {
    case 'decision':
      return `It is watched because ${disc.decided_by || 'someone'} approved it${disc.decision_scope === 'all' ? ' on every server' : ''}.`;
    case 'rule':
      return `It is watched by the discovery rule ${disc.rule || '(unnamed)'}${disc.rule_file ? ` in ${disc.rule_file}` : ''}.`;
    case 'default':
      return 'It is watched by default: this kind of item needs no approval.';
    case 'kept':
      return 'It is kept watched from before: no rule or decision says otherwise.';
  }
  return 'Why it is watched is not known yet.';
}

function howCheckWorks(d) {
  const c = d && d.check;
  if (!c || typeof c !== 'object') return null;
  const s = d.settings || {};
  const tags = c.tags && typeof c.tags === 'object' ? c.tags : {};
  const what = TYPE_TEXT[c.type] || checkKinds.typeText(c.type) || `a ${c.type} check`;
  const iv = every(s.interval_ms || c.interval_ms);
  const host = c.host || tags.host || '';
  const lines = [];
  let summary;

  switch (true) {
    case c.source === 'data_source':
      summary = `Reported by the data source ${tags.source || '(unknown)'}${host ? ` for ${host}` : ''}.`;
      lines.push(`Uptight does not run this check itself: the source sends ${what} and Uptight compares it with the thresholds.`);
      lines.push('When the source stops reporting this reading for its stale_after, the check turns unknown, and after a few unknown results it opens a "no data" warning.');
      lines.push('A host the source stops reporting altogether is forgotten after its forget_after: its checks are retired and their incidents resolved.');
      break;
    case c.type === 'internal':
      summary = 'Uptight\'s own check: it goes down when the config cannot be loaded or applied.';
      break;
    case c.type === 'vulnerability':
      summary = 'Raised by central from the vulnerability matches of the servers\' installed packages.';
      break;
    case c.source === 'heartbeat':
      summary = `The heartbeat of the agent on ${host || 'its server'}: it goes down when the agent stops pushing results.`;
      break;
    case !!c.agent_id && c.source === 'discovered':
      summary = `Run by the Uptight agent on ${host || 'its server'}${iv ? ` every ${iv}` : ''}: it watches ${what} the agent discovered there.`;
      if (d.discovery && typeof d.discovery === 'object') lines.push(watchedBecause(d.discovery));
      break;
    case !!c.agent_id:
      summary = `Run by the Uptight agent on ${host || 'its server'}${iv ? ` every ${iv}` : ''}: ${what}${c.file ? `, defined in ${c.file}` : ''}.`;
      break;
    case Array.isArray(d.locations) && d.locations.length > 0: {
      const n = d.locations.length;
      summary = `Run${iv ? ` every ${iv}` : ''} from ${times(n, 'location', 'locations')}: ${what}.`;
      if (Number.isInteger(d.quorum) && d.quorum > 1) lines.push(`A failure counts only when ${d.quorum} locations agree.`);
      break;
    }
    default: {
      const where = c.owner === 'ui' ? 'created in the UI' : c.file ? `defined in ${c.file}` : '';
      summary = `Run by central${iv ? ` every ${iv}` : ''}: ${what}${where ? `, ${where}` : ''}.`;
      if (Number.isFinite(s.timeout_ms) && s.timeout_ms > 0) lines.push(`A run that takes longer than ${view.duration(s.timeout_ms)} fails.`);
    }
  }

  const fail = Number(s.fail_threshold);
  const rec = Number(s.recovery_threshold);
  if (c.type !== 'internal' && Number.isInteger(fail) && fail > 0 && Number.isInteger(rec) && rec > 0) {
    lines.push(`An incident opens after ${times(fail, 'failed result', 'failed results in a row')} and resolves after ${times(rec, 'good result', 'good results in a row')}.`);
  }
  if (c.type !== 'internal' && c.type !== 'vulnerability' && c.source !== 'data_source' && c.source !== 'heartbeat' &&
      Number.isInteger(s.retry_interval_ms) && s.retry_interval_ms > 0 && iv) {
    const retry = s.retry_interval_ms >= 1000 ? view.duration(s.retry_interval_ms) : `${s.retry_interval_ms}ms`;
    lines.push(`While down, it retries every ${retry} instead of waiting ${iv} (warnings keep ${iv}).`);
  }
  if (['disk', 'cpu', 'memory', 'io'].includes(c.type)) {
    lines.push('Above the warning threshold the check is a warning; above the critical threshold it is down (shown as critical).');
  }
  return { summary, lines };
}

module.exports = { howCheckWorks };
