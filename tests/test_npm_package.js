'use strict';
// The npm launcher with stand-in akdbx wheels that have no dependencies, so pip needs no network.
const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const ROOT = path.resolve(__dirname, '..');
const PYTHON = process.env.AKDBX_TEST_PYTHON || (process.platform === 'win32' ? 'python' : 'python3');
const {homeDirectory} = require(path.join(ROOT, 'npm', 'lib', 'launch.js'));

const MAKE_WHEEL = String.raw`
import base64, hashlib, sys, zipfile
version, out = sys.argv[1], sys.argv[2]
cli = '''import sys
def main():
    print("akdbx-fake", __import__("akdbx").__version__, *sys.argv[1:])
    return int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
'''
info = f'akdbx-{version}.dist-info'
files = {
    'akdbx/__init__.py': f'__version__ = "{version}"\n',
    'akdbx/cli.py': cli,
    f'{info}/METADATA': f'Metadata-Version: 2.1\nName: akdbx\nVersion: {version}\n',
    f'{info}/WHEEL': 'Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n',
    f'{info}/entry_points.txt': '[console_scripts]\nakdbx = akdbx.cli:main\nakdbx-browser-import = akdbx.cli:main\n',
}
record = []
with zipfile.ZipFile(out, 'w') as wheel:
    for name, text in files.items():
        data = text.encode()
        wheel.writestr(name, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
        record.append(f'{name},sha256={digest},{len(data)}')
    record.append(f'{info}/RECORD,,')
    wheel.writestr(f'{info}/RECORD', '\n'.join(record) + '\n')
`;

const scratchFolders = [];
test.after(() => {
  for (const dir of scratchFolders) fs.rmSync(dir, {recursive: true, force: true});
});

function scratch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'akdbx-npm-'));
  scratchFolders.push(dir);
  return dir;
}

/** An npm package folder like the release builds, around a stand-in wheel of this version. */
function makePackage(dir, version, {wrongHash = false} = {}) {
  const pkg = path.join(dir, `package-${version}`);
  fs.cpSync(path.join(ROOT, 'npm'), pkg, {recursive: true});
  fs.mkdirSync(path.join(pkg, 'python'));
  const file = `akdbx-${version}-py3-none-any.whl`;
  const made = childProcess.spawnSync(PYTHON, ['-c', MAKE_WHEEL, version, path.join(pkg, 'python', file)]);
  assert.equal(made.status, 0, String(made.stderr));
  let sha256 = crypto.createHash('sha256').update(fs.readFileSync(path.join(pkg, 'python', file))).digest('hex');
  if (wrongHash) sha256 = '0'.repeat(64);
  fs.writeFileSync(path.join(pkg, 'python', 'wheel.json'), JSON.stringify({version, file, sha256}));
  return pkg;
}

function env(home) {
  return {...process.env, AKDBX_NPM_HOME: home, AKDBX_PYTHON: PYTHON};
}

function launch(pkg, home, args = [], name = 'akdbx') {
  return childProcess.spawnSync(process.execPath, [path.join(pkg, 'bin', `${name}.js`), ...args],
    {env: env(home), encoding: 'utf8', timeout: 180000});
}

test('the first run installs the wheel; stdout and the exit status are the command\'s own', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pkg = makePackage(dir, '9.9.1');
  const first = launch(pkg, home, ['3', 'x y']);
  assert.equal(first.stdout, 'akdbx-fake 9.9.1 3 x y\n');
  assert.equal(first.status, 3, first.stderr);
  assert.match(first.stderr, /creating a Python environment/);
  const marker = path.join(home, 'venv', 'akdbx-npm.json');
  assert.equal(JSON.parse(fs.readFileSync(marker, 'utf8')).version, '9.9.1');
  const before = fs.statSync(marker).mtimeMs;
  const again = launch(pkg, home, ['status']);
  assert.equal(again.status, 0);
  assert.equal(again.stdout, 'akdbx-fake 9.9.1 status\n');
  assert.equal(again.stderr, '');
  assert.equal(fs.statSync(marker).mtimeMs, before);
  const other = launch(pkg, home, [], 'akdbx-browser-import');
  assert.equal(other.stdout, 'akdbx-fake 9.9.1\n');
});

test('an update installs into the same environment and asks for a broker restart', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  assert.equal(launch(makePackage(dir, '9.9.1'), home).status, 0);
  const python = fs.realpathSync(path.join(home, 'venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python'));
  const update = launch(makePackage(dir, '9.10.0'), home);
  assert.equal(update.status, 0, update.stderr);
  assert.equal(update.stdout, 'akdbx-fake 9.10.0\n');
  assert.doesNotMatch(update.stderr, /creating a Python environment/);
  assert.match(update.stderr, /Restart a running broker/);
  assert.equal(fs.realpathSync(path.join(home, 'venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python')), python);
});

test('a wheel that does not match its recorded SHA-256 is never installed', () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const result = launch(makePackage(dir, '9.9.1', {wrongHash: true}), home);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /does not match its recorded SHA-256/);
  assert.equal(fs.existsSync(path.join(home, 'venv')), false);
});

test('two first runs at once share one install', async () => {
  const dir = scratch();
  const home = path.join(dir, 'home');
  const pkg = makePackage(dir, '9.9.1');
  const runs = [1, 2].map((n) => new Promise((resolve) => {
    const child = childProcess.spawn(process.execPath, [path.join(pkg, 'bin', 'akdbx.js'), String(n)], {env: env(home)});
    let stdout = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.on('exit', (status) => resolve({status, stdout}));
  }));
  const results = await Promise.all(runs);
  assert.deepEqual(results.map((r) => r.status), [1, 2]);
  assert.deepEqual(results.map((r) => r.stdout), ['akdbx-fake 9.9.1 1\n', 'akdbx-fake 9.9.1 2\n']);
  assert.equal(fs.existsSync(path.join(home, 'install.lock')), false);
});

test('the environment folder follows the platform convention', () => {
  assert.equal(homeDirectory({AKDBX_NPM_HOME: '/x/y'}, 'linux'), '/x/y');
  assert.throws(() => homeDirectory({AKDBX_NPM_HOME: 'relative'}, 'linux'), /absolute/);
  assert.equal(homeDirectory({XDG_DATA_HOME: '/data'}, 'linux'), path.join('/data', 'akdbx', 'npm'));
  assert.equal(homeDirectory({}, 'linux'), path.join(os.homedir(), '.local', 'share', 'akdbx', 'npm'));
  assert.equal(homeDirectory({}, 'darwin'), path.join(os.homedir(), 'Library', 'Application Support', 'akdbx', 'npm'));
  assert.equal(homeDirectory({LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local'}, 'win32'),
    path.join('C:\\Users\\u\\AppData\\Local', 'akdbx', 'npm'));
});
