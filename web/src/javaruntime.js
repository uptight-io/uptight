'use strict';

// The Java runtime an agent reports for a java item: vendor (a label such as
// "Eclipse Temurin", '' when unknown), version ('' when unknown) and
// vendor_source, how the agent knows: 'release' (the JDK's release file),
// 'path' (only the install path) or '' (unknown). Shared by the Inventory →
// Java page, the Discovered page and the check page. Every function returns
// plain text; the templates escape it.

const SOURCES = ['release', 'path'];

function str(v) {
  return typeof v === 'string' ? v : '';
}

// sourceNote is the short note on how the vendor is known: 'from release',
// 'from path', or '' when unknown.
function sourceNote(source) {
  return SOURCES.includes(source) ? `from ${source}` : '';
}

// sourceTitle explains sourceNote in a sentence, for a title attribute.
function sourceTitle(source) {
  if (source === 'release') return "Read from the JDK's release file (IMPLEMENTOR)";
  if (source === 'path') return 'Guessed from where Java is installed; the JDK has no readable release file';
  return '';
}

// vendorLabel is the vendor, or 'Unknown' when the agent could not tell.
function vendorLabel(vendor) {
  return str(vendor) || 'Unknown';
}

// runtimeText is "Eclipse Temurin 17.0.9 (from release)" for an object with
// vendor, version and vendor_source; '' when it has neither vendor nor
// version (an older agent, or nothing known).
function runtimeText(o) {
  const x = o && typeof o === 'object' ? o : {};
  const vendor = str(x.vendor);
  const version = str(x.version);
  if (!vendor && !version) return '';
  const note = vendor ? sourceNote(x.vendor_source) : '';
  return `${vendor || 'Unknown vendor'}${version ? ` ${version}` : ''}${note ? ` (${note})` : ''}`;
}

// vendorSummary is a java group's vendors as "Eclipse Temurin (2), Azul Zulu
// (1)"; '' when there are none or every host's vendor is unknown.
function vendorSummary(vendors) {
  const list = (Array.isArray(vendors) ? vendors : []).filter(v => v && typeof v === 'object' && Number.isSafeInteger(v.count));
  if (!list.some(v => str(v.vendor))) return '';
  return list.map(v => `${vendorLabel(v.vendor)} (${v.count})`).join(', ');
}

module.exports = { sourceNote, sourceTitle, vendorLabel, runtimeText, vendorSummary };
