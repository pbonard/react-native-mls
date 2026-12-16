// Regenerates the Node (N-API) bindings in test/napi before every run, so
// `yarn test` works on a fresh checkout and never tests stale bindings after
// a change to the Rust code. Cargo builds incrementally, so this is quick
// once the first build is done.
const { execFileSync } = require('node:child_process');
const path = require('node:path');

module.exports = function globalSetup() {
  execFileSync(
    'bash',
    [path.join(__dirname, '..', 'scripts', 'test-bindings.sh')],
    { stdio: ['ignore', 'ignore', 'inherit'] }
  );
};
