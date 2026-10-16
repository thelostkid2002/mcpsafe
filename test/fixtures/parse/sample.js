const { exec } = require('child_process');

function runGit(branch) {
  exec('git checkout ' + branch);
}

module.exports = { runGit };
