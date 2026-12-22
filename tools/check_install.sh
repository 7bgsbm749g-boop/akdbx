#!/usr/bin/env bash
# Install the wheel and the npm package as users do, and run them.
# Usage: tools/check_install.sh VERSION WHEEL NPM_TGZ
# The Release workflow runs it on the release files; the Tests workflow runs it
# on every pull request, so a broken install fails before a tag, not after.
set -euo pipefail
version=$1 wheel=$2 tgz=$3
temp=${RUNNER_TEMP:-$(mktemp -d)}

python -m venv "$temp/clean"
if [ -x "$temp/clean/bin/python" ]; then py=$temp/clean/bin/python; else py=$temp/clean/Scripts/python; fi
"$py" -m pip install --quiet "$wheel"
# Windows prints CRLF; command substitution strips only the LF.
installed=$("$py" -m akdbx.cli --version | tr -d '\r')
test "$installed" = "$version"
# Check the skill that setup finds in the wheel with no checkout on the import path.
"$py" -I - <<'PY'
import sysconfig
from pathlib import Path
from tempfile import TemporaryDirectory

from akdbx.cli import parser
from akdbx.setup_cli import Setup

with TemporaryDirectory() as home:
    args = parser().parse_args(['setup', '--link-skill', '--dry-run'])
    setup = Setup(args, ui=None, home=home, env={'LOCALAPPDATA': home})
    skill = setup.skill_source()
    assert skill == Path(sysconfig.get_path('data')) / 'share/akdbx/skills/akdbx', skill
    for file in ('SKILL.md', 'agents/openai.yaml', 'references/site-access.md',
                 'references/target-fill.md', 'references/extension.md', 'references/pairing-notifications.md'):
        assert (skill / file).read_text(encoding='utf-8').strip(), file
PY
# The platform dependency comes from the same wheel's markers.
case "${RUNNER_OS:-$(uname -s)}" in
  Windows|MINGW*|MSYS*) "$py" -c "import win32api, akdbx.windows_rpc" ;;
  macOS|Darwin) "$py" -c "import akdbx.macos, akdbx.cli" ;;
  *) "$py" -c "import Xlib, akdbx.target" ;;
esac

prefix="$temp/npm-global"
# ./ makes it a file path: npm reads "npm-dist/akdbx-X.tgz" as the GitHub repository npm-dist/akdbx-X.tgz.
case "$tgz" in /*|./*|[A-Za-z]:*) ;; *) tgz=./$tgz ;; esac
npm install --global --prefix "$prefix" "$tgz"
if [ -d "$prefix/node_modules/akdbx" ]; then package="$prefix/node_modules/akdbx"; else package="$prefix/lib/node_modules/akdbx"; fi
export AKDBX_NPM_HOME="$temp/akdbx-npm"
# The first run makes the environment and installs the wheel; the second reuses it.
for run in first second; do
  installed=$(node "$package/bin/akdbx.js" --version | tr -d '\r')
  test "$installed" = "$version"
done
node "$package/bin/akdbx-browser-import.js" --help > /dev/null
echo "akdbx $version installs and runs from the wheel and from npm"
