'use strict';

// The container check type (src/checkkinds.js): one compose service, its
// replicas grouped, or one standalone container, watched by the agent on a
// Docker host. Its up line is the agent's message, such as
// "running 3/3 · healthy · nginx:1.25.4 · up 2d".
module.exports = {
  type: 'container',
  label: 'Container',
  text: 'a container',
  runNow: true,
  upShowsMessage: true,
};
