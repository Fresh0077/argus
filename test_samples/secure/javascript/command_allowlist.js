const { execFile } = require('child_process');

const ALLOWED = new Set(['uptime', 'whoami']);

function run(name, callback) {
  if (!ALLOWED.has(name)) {
    callback(new Error('denied'));
    return;
  }
  execFile(name, [], callback);
}
