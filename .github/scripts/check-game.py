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


def run_cases(game, package, target, cases):
    # libtest exits successfully if a filter matches nothing. Require
    # a passing result for every named case, including after pin updates.
    cmd = ['cargo', 'test', '--locked', '-p', package, *target, '--',
           '--exact', '--format', 'pretty', '--color', 'never', '--test-threads=1', *cases]
    result = subprocess.run(cmd, cwd=game, stdout=subprocess.PIPE, text=True)
    print(result.stdout, flush=True)
    result.check_returncode()
    passed = set(re.findall(r'^test (\S+) \.\.\. ok$', result.stdout, re.MULTILINE))
    missing = set(cases) - passed
    if missing:
        raise ValueError(f'Missing or ignored {package} cases: {sorted(missing)}')


def verify(game, package):
    def cargo(*args):
        subprocess.run(['cargo', *args], cwd=game, check=True)

    # Refuse a stale lockfile before making any change.
    cargo('tree', '--locked', '-p', package, '--depth', '1')
    changed = redirect(game)
    cargo('tree', '-p', package, '--depth', '1')
    packages = tomllib.loads((game / 'Cargo.lock').read_text())['package']
    # Cluster Flock uses the session crate indirectly through fray-net.
    for name in changed | {'fray-session'}:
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

    # Exercise host handover on an otherwise idle runner. Keep the games'
    # wall-clock limits, and run one test at a time.
    if package == 'race-session':
        run_cases(game, package, ['--test', 'migration'], [
            'a_lagging_ready_does_not_run_the_other_survivors_clock_past_c',
            'a_parked_racer_silent_for_six_seconds_departs_by_the_native_silence_rule',
            'a_receipt_held_past_the_skew_budget_soft_pauses_and_the_room_commits_on',
            'a_second_host_failure_is_not_taken_over_and_ends_the_session',
            'a_steady_60_ms_commit_cycle_clears_the_behind_pause',
        ])
        run_cases(game, 'stampede', ['--lib'], [
            'online::tests::a_backup_in_the_garage_is_brought_to_the_consent_prompt_and_arms',
            'online::tests::a_backup_stall_past_the_skew_budget_soft_pauses_the_host_and_play_goes_on',
            'online::tests::a_standby_whose_own_redial_fails_after_the_pin_keeps_the_room_armed_and_takes_over',
            'online::tests::the_standby_players_leave_keeps_the_standby_and_a_seatless_takeover_resumes_survivors',
        ])
    elif package == 'twang-session':
        run_cases(game, 'twang-thang', ['--lib'], [
            'online::session::armed::tests::a_backup_stall_at_the_start_of_play_reads_as_getting_the_backup_ready',
            'online::host_link::tests::a_peer_is_bluetooth_only_through_the_bluetooth_door',
            'ui::layout_tests::a_joiners_own_seat_row_keeps_room_for_the_name_at_phone_widths',
        ])


if __name__ == '__main__':
    verify(Path(sys.argv[1]).resolve(), sys.argv[2])
