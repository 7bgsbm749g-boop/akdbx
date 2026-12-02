'use strict';
// akdbx is a Python program. This launcher keeps one private Python virtual
// environment per user, installs the wheel that ships inside this npm package
// into it (checked against the SHA-256 that the release recorded), and then
// runs the requested akdbx command with the caller's arguments.
//
// The environment has a fixed path, so the broker service, the browser
// extension launchers and the agent skill link that `akdbx setup` writes keep
// working after an npm update. An update installs the new wheel into the same
// environment, as `pip install --upgrade` would; restart the broker after it.

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PACKAGE_ROOT = path.resolve(__dirname, '..');
const MIN_PYTHON = [3, 11];
const LOCK_STALE_MS = 20 * 60 * 1000;
const LOCK_WAIT_MS = 20 * 60 * 1000;
const WINDOWS = process.platform === 'win32';

class LaunchError extends Error {}

function say(message) {
  process.stderr.write(`akdbx (npm): ${message}\n`);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function packagedWheel() {
  const record = readJson(path.join(PACKAGE_ROOT, 'python', 'wheel.json'));
  if (!/^akdbx-\d+\.\d+\.\d+-py3-none-any\.whl$/.test(record.file || '')
      || !/^[0-9a-f]{64}$/.test(record.sha256 || '')) {
    throw new LaunchError('this npm package has an invalid python/wheel.json; reinstall akdbx');
  }
  return {version: record.version, file: path.join(PACKAGE_ROOT, 'python', record.file), sha256: record.sha256};
}

/** The per-user folder that holds the environment. AKDBX_NPM_HOME overrides it. */
function homeDirectory(env = process.env, platform = process.platform) {
  if (env.AKDBX_NPM_HOME) {
    if (!path.isAbsolute(env.AKDBX_NPM_HOME)) throw new LaunchError('AKDBX_NPM_HOME must be an absolute path');
    return env.AKDBX_NPM_HOME;
  }
  if (platform === 'win32') {
    const base = env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(base, 'akdbx', 'npm');
  }
  if (platform === 'darwin') return path.join(os.homedir(), 'Library', 'Application Support', 'akdbx', 'npm');
  const data = env.XDG_DATA_HOME && path.isAbsolute(env.XDG_DATA_HOME)
    ? env.XDG_DATA_HOME : path.join(os.homedir(), '.local', 'share');
  return path.join(data, 'akdbx', 'npm');
}

function venvPaths(home) {
  const venv = path.join(home, 'venv');
  const bin = path.join(venv, WINDOWS ? 'Scripts' : 'bin');
  return {
    venv,
    python: path.join(bin, WINDOWS ? 'python.exe' : 'python'),
    command: (name) => path.join(bin, WINDOWS ? `${name}.exe` : name),
    marker: path.join(venv, 'akdbx-npm.json'),
  };
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function installed(paths, wheel) {
  try {
    const marker = readJson(paths.marker);
    return marker.version === wheel.version && marker.sha256 === wheel.sha256 && fs.existsSync(paths.python);
  } catch (error) {
    return false;
  }
}

function run(argv, options = {}) {
  return childProcess.spawnSync(argv[0], argv.slice(1), {windowsHide: true, ...options});
}

function pythonVersion(argv) {
  // ensurepip is what `python -m venv` needs; Debian and Ubuntu ship it separately (python3-venv).
  const probe = 'import sys, venv, ensurepip; print("%d.%d" % sys.version_info[:2])';
  const result = run([...argv, '-c', probe], {encoding: 'utf8', timeout: 30000});
  if (result.status !== 0 || typeof result.stdout !== 'string') return null;
  const match = /^(\d+)\.(\d+)\s*$/.exec(result.stdout);
  return match ? [Number(match[1]), Number(match[2])] : null;
}

function atLeast(version, minimum) {
  return version[0] > minimum[0] || (version[0] === minimum[0] && version[1] >= minimum[1]);
}

function findPython(env = process.env) {
  const wanted = MIN_PYTHON.join('.');
  if (env.AKDBX_PYTHON) {
    const version = pythonVersion([env.AKDBX_PYTHON]);
    if (!version || !atLeast(version, MIN_PYTHON)) {
      throw new LaunchError(`AKDBX_PYTHON (${env.AKDBX_PYTHON}) is not Python ${wanted} or newer with the venv module`);
    }
    return [env.AKDBX_PYTHON];
  }
  const candidates = WINDOWS
    ? [['py', '-3'], ['python'], ['python3']]
    : [['python3.14'], ['python3.13'], ['python3.12'], ['python3.11'], ['python3'], ['python']];
  let tooOld = null;
  for (const argv of candidates) {
    const version = pythonVersion(argv);
    if (!version) continue;
    if (atLeast(version, MIN_PYTHON)) return argv;
    tooOld = tooOld || `${argv.join(' ')} is Python ${version.join('.')}`;
  }
  const hint = WINDOWS
    ? 'Install Python from https://www.python.org/downloads/ (or `winget install Python.Python.3.13`)'
    : process.platform === 'darwin'
      ? 'Install Python from https://www.python.org/downloads/ (or `brew install python`)'
      : 'Install python3 and python3-venv with your package manager';
  throw new LaunchError(`akdbx needs Python ${wanted} or newer with the venv module`
    + `${tooOld ? ` (${tooOld})` : ''}. ${hint}, or set AKDBX_PYTHON to its path.`);
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

/** Run `work` while holding an exclusive lock folder, so two first runs never install at once. */
function withLock(home, work) {
  const lock = path.join(home, 'install.lock');
  const owner = path.join(lock, 'owner.json');
  const started = Date.now();
  let told = false;
  for (;;) {
    try {
      fs.mkdirSync(lock);
      fs.writeFileSync(owner, JSON.stringify({pid: process.pid, host: os.hostname(), at: Date.now()}));
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    let stale = false;
    try {
      const info = readJson(owner);
      stale = Date.now() - info.at > LOCK_STALE_MS || (info.host === os.hostname() && !processAlive(info.pid));
    } catch (error) {
      // The owner may still be writing its record; a lock that stays without one is stale.
      try { stale = Date.now() - fs.statSync(lock).mtimeMs > 30000; } catch (statError) { continue; }
    }
    if (stale) {
      fs.rmSync(lock, {recursive: true, force: true});
      continue;
    }
    if (Date.now() - started > LOCK_WAIT_MS) {
      throw new LaunchError(`another akdbx install holds ${lock}; remove that folder if no install is running`);
    }
    if (!told) {
      say('waiting for another akdbx install to finish');
      told = true;
    }
    sleep(500);
  }
  try {
    return work();
  } finally {
    fs.rmSync(lock, {recursive: true, force: true});
  }
}

function checked(result, what) {
  if (result.error) throw new LaunchError(`${what} failed: ${result.error.message}`);
  if (result.status !== 0) throw new LaunchError(`${what} failed (exit ${result.status ?? result.signal})`);
}

function install(paths, wheel) {
  if (sha256(wheel.file) !== wheel.sha256) {
    throw new LaunchError(`${wheel.file} does not match its recorded SHA-256; reinstall the akdbx npm package`);
  }
  // Child output goes to stderr: stdout belongs to the akdbx command (often JSON).
  const quiet = {stdio: ['ignore', 2, 2]};
  let upgrade = false;
  if (!fs.existsSync(paths.python)) {
    fs.rmSync(paths.venv, {recursive: true, force: true});
    const python = findPython();
    say(`creating a Python environment in ${paths.venv}`);
    checked(run([...python, '-m', 'venv', paths.venv], quiet), 'creating the Python environment');
  } else {
    upgrade = fs.existsSync(paths.marker);
    fs.rmSync(paths.marker, {force: true});
  }
  say(`installing akdbx ${wheel.version} and its Python dependencies`);
  checked(run([paths.python, '-m', 'pip', 'install', '--quiet', '--disable-pip-version-check',
    '--no-input', '--upgrade', wheel.file], {...quiet, env: {...process.env, PIP_REQUIRE_VIRTUALENV: '1'}}),
  `installing akdbx ${wheel.version} with pip`);
  const probe = run([paths.python, '-c', 'import akdbx; print(akdbx.__version__)'], {encoding: 'utf8'});
  if (probe.status !== 0 || probe.stdout.trim() !== wheel.version) {
    throw new LaunchError(`the environment does not import akdbx ${wheel.version} after the install`);
  }
  fs.writeFileSync(paths.marker, JSON.stringify({version: wheel.version, sha256: wheel.sha256}) + '\n');
  if (upgrade) say(`akdbx ${wheel.version} is installed. Restart a running broker to use it.`);
}

function ensureInstalled(home, wheel) {
  const paths = venvPaths(home);
  if (installed(paths, wheel)) return paths;
  fs.mkdirSync(home, {recursive: true, mode: 0o700});
  withLock(home, () => {
    if (!installed(paths, wheel)) install(paths, wheel);
  });
  return paths;
}

function exec(command, args) {
  if (!WINDOWS && typeof process.execve === 'function') {
    // Replace this Node process, so a service manager sees akdbx itself (signals, exit status, PID).
    process.execve(command, [command, ...args], process.env);
  }
  const child = childProcess.spawn(command, args, {stdio: 'inherit', windowsHide: false});
  const forward = (signal) => () => { if (!WINDOWS) child.kill(signal); };
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, forward(signal));
  child.on('error', (error) => {
    say(`could not start ${command}: ${error.message}`);
    process.exit(1);
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      process.removeAllListeners(signal);
      process.kill(process.pid, signal);
    }
    process.exit(code ?? 1);
  });
}

function main(name) {
  try {
    const wheel = packagedWheel();
    const paths = ensureInstalled(homeDirectory(), wheel);
    exec(paths.command(name), process.argv.slice(2));
  } catch (error) {
    if (!(error instanceof LaunchError)) throw error;
    say(error.message);
    process.exit(1);
  }
}

module.exports = {main, homeDirectory, venvPaths, findPython, LaunchError};
