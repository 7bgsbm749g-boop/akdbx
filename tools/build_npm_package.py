"""Build the akdbx npm package folder around one release wheel.

    python tools/build_npm_package.py dist/akdbx-1.2.3-py3-none-any.whl build/npm

The output folder gets the files of ``npm/``, the wheel under ``python/``, a
``python/wheel.json`` with its SHA-256, the LICENSE, and the package version
from ``pyproject.toml``. ``npm pack build/npm`` then makes the tarball.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build(wheel, output):
    with open(ROOT / 'pyproject.toml', 'rb') as stream:
        version = tomllib.load(stream)['project']['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+', version):
        raise SystemExit(f'pyproject version {version!r} is not X.Y.Z')
    wheel = Path(wheel)
    if wheel.name != f'akdbx-{version}-py3-none-any.whl' or not wheel.is_file():
        raise SystemExit(f'{wheel} is not the akdbx {version} universal wheel')
    output = Path(output)
    if output.exists():
        if not output.is_dir() or any(output.iterdir()):
            raise SystemExit(f'{output} must be a new or empty folder')
    shutil.copytree(ROOT / 'npm', output, dirs_exist_ok=True)
    shutil.copyfile(ROOT / 'LICENSE', output / 'LICENSE')
    package_file = output / 'package.json'
    package = json.loads(package_file.read_text(encoding='utf-8'))
    package['version'] = version
    package_file.write_text(json.dumps(package, indent=2) + '\n', encoding='utf-8')
    python = output / 'python'
    python.mkdir()
    shutil.copyfile(wheel, python / wheel.name)
    digest = hashlib.sha256((python / wheel.name).read_bytes()).hexdigest()
    record = dict(version=version, file=wheel.name, sha256=digest)
    (python / 'wheel.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('wheel')
    parser.add_argument('output')
    args = parser.parse_args(argv)
    print(json.dumps(build(args.wheel, args.output)))


if __name__ == '__main__':
    sys.exit(main())
