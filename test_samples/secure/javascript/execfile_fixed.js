const { execFile } = require('child_process');

function listFiles(callback) {
  execFile('/bin/ls', ['-l'], callback);
}
