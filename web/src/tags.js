'use strict';

const LINE = /^\s*([^=\s]+)\s*=\s*(.+?)\s*$/;

// parseTags reads a textarea of one k=v per line (blank lines skipped) into
// {k: [v, …]}, repeated keys appending. It returns null when there is no
// valid line or any line is invalid.
function parseTags(text) {
  const tags = {};
  let n = 0;
  for (const line of String(text || '').split(/\r?\n/)) {
    if (line.trim() === '') continue;
    const m = LINE.exec(line);
    if (!m) return null;
    (tags[m[1]] = tags[m[1]] || []).push(m[2]);
    n += 1;
  }
  return n > 0 ? tags : null;
}

module.exports = { parseTags };
