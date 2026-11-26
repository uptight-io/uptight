'use strict';

// The container-runtime check type (src/checkkinds.js): the container
// engine of a host, checked as <host>:docker-daemon. Its up line is the
// agent's message, such as "Docker 29.5.2 · API 1.54".
module.exports = {
  type: 'container-runtime',
  label: 'Container runtime',
  text: 'a container engine',
  runNow: true,
  upShowsMessage: true,
};
