"""Test one disposable, pinned game checkout against this Fray tree."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

FRAY = Path(__file__).resolve().parents[2]
SOURCE = 'https://github.com/forgesworn/fray'
PIN = re.compile(r'git = "' + re.escape(SOURCE) + r'", rev = "[0-9a-f]{40}"')


def redirect(game):
    # Preserve aliases, features and optional dependencies. A global Cargo
    # patch would also redirect Signet Play's independent fray-relays pin.
    crates = {}
    for manifest in (FRAY / 'crates').glob('*/Cargo.toml'):
        name = tomllib.loads(manifest.read_text())['package']['name']
        crates[name] = manifest.parent
    changed = set()
    for manifest in [game / 'Cargo.toml', game / 'app/Cargo.toml', *game.glob('crates/*/Cargo.toml')]:
        text = manifest.read_text()
        lines = text.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if SOURCE not in line or line.lstrip().startswith('#'):
                continue
            alias, dep = next(iter(tomllib.loads(line).items()))
            name = dep.get('package', alias)
            path = json.dumps(str(crates[name]), ensure_ascii=False)
            lines[i], count = PIN.subn(lambda _: f'path = {path}', line)
            if count != 1:
                raise ValueError(f'Unexpected Fray source for {name} in {manifest}')
            changed.add(name)
        if text != ''.join(lines):
            manifest.write_text(''.join(lines))
    if not {'fray-net', 'fray-keep', 'fray-netlab'} <= changed:
        raise ValueError(f'Incomplete game dependency replacement: {sorted(changed)}')
    return changed


def verify(game, package):
    def cargo(*args):
        subprocess.run(['cargo', *args], cwd=game, check=True)

    # Refuse a stale lockfile before making any change.
    cargo('tree', '--locked', '-p', package, '--depth', '1')
    changed = redirect(game)
    cargo('tree', '-p', package, '--depth', '1')
    packages = tomllib.loads((game / 'Cargo.lock').read_text())['package']
    for name in changed:
        sources = [p.get('source') for p in packages if p['name'] == name]
        if name == 'fray-relays':
            # The older transitive relay dependency may coexist.
            sources = [src for src in sources if not src]
        if sources != [None]:
            raise ValueError(f'Expected one local {name}, got {sources}')
    cargo('check', '--locked', '--workspace', '--tests')
    tests = ['--lib']
    if package == 'twang-session':
        tests.extend(['--test', 'dedicated_host', '--test', 'keep_listener'])
    cargo('test', '--locked', '-p', package, *tests, '--', '--test-threads=1')


if __name__ == '__main__':
    verify(Path(sys.argv[1]).resolve(), sys.argv[2])
