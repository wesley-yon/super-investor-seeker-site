"""Audit the explicit public tree and the credential boundary of its workflows."""
import json, re, subprocess, sys
from pathlib import Path
import yaml
try: from scripts.publisher_bootstrap import validate_approval
except ImportError:
    try: from publisher_bootstrap import validate_approval
    except ImportError: from bootstrap import validate_approval
RETIRED_WORKFLOWS = frozenset({
    'activate-insider-pilot.yml', 'refresh-insider-daily.yml', 'maintain-insider-checkpoint.yml',
    'verify-insider-checkpoint.yml', 'verify-private-candidate.yml', 'update-clock.yml', 'keepalive.yml',
})
WORKFLOWS = {
    'deploy-pages.yml', 'finalize-private-snapshots.yml', 'publish-pages.yml', 'refresh-cusip-registry.yml',
    'update-data.yml', 'verify-environment-credentials.yml', 'publisher-checks.yml', 'rollback-pages.yml', 'check-candidate-release.yml',
}
PUBLIC_ONLY_WORKFLOWS = frozenset({'publisher-checks.yml'})
FILES = {'README.md', 'LICENSE', '.gitignore', 'bootstrap.py', 'check.py', 'implementation-approval.json',
         'requirements.txt', '.github/dependabot.yml', 'tests/test_bootstrap.py'} | {'.github/workflows/' + n for n in WORKFLOWS}
HISTORICAL_FILES = FILES | {'.github/workflows/' + n for n in RETIRED_WORKFLOWS}
def audit(root, *, history=False):
    root = Path(root)
    paths = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and '.git' not in p.parts and '__pycache__' not in p.parts}
    if history:
        for commit in subprocess.check_output(['git', '-C', str(root), 'rev-list', '--all'], text=True).splitlines():
            if not set(subprocess.check_output(['git', '-C', str(root), 'ls-tree', '-r', '--name-only', commit], text=True).splitlines()) <= HISTORICAL_FILES:
                raise ValueError('Unexpected file in public history')
    if paths != FILES: raise ValueError('Public tree differs from explicit publisher allowlist')
    for name in paths:
        if (root / name).is_symlink(): raise ValueError('Public symlink is forbidden')
    validate_approval(json.loads((root / 'implementation-approval.json').read_text()), 'wesley-yon/super-investor-seeker', require_configured=history)
    deps = yaml.safe_load((root / '.github/dependabot.yml').read_text())
    if deps.get('version') != 2 or not any(u.get('package-ecosystem') == 'github-actions' and u.get('directory') == '/' and u.get('schedule', {}).get('interval') == 'weekly' for u in deps.get('updates', [])):
        raise ValueError('Weekly Actions dependency updates are required')
    for name in WORKFLOWS:
        raw = (root / '.github/workflows' / name).read_text(); w = yaml.safe_load(raw); events = w.get('on', w.get(True, {}))
        if 'pull_request_target' in events: raise ValueError('Privileged PR event forbidden')
        if name in PUBLIC_ONLY_WORKFLOWS and any(t in raw for t in ('secrets.', 'private-data', 'github-pages', 'IMPLEMENTATION_READER')): raise ValueError('Public checks must have no private access')
        if 'pull_request' in events and name != 'publisher-checks.yml': raise ValueError('Private workflow exposed to public pull requests')
        for job in w['jobs'].values():
            if 'steps' not in job: continue
            fetched = False
            for step in job['steps']:
                action, cmd = step.get('uses', ''), step.get('run', '')
                if action and not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}', action): raise ValueError('Action must be pinned to an exact commit')
                if action.startswith(('actions/cache', 'actions/upload-artifact')): raise ValueError('Private caches and diagnostic artifacts forbidden')
                if action.startswith('actions/checkout') and step.get('with', {}).get('persist-credentials') is not False: raise ValueError('Checkout may persist credentials')
                if action.startswith('actions/checkout') and 'repository' in step.get('with', {}): raise ValueError('Private code must pass through quiet transport')
                if action.startswith('actions/setup-python') and 'cache' in step.get('with', {}): raise ValueError('Dependency cache forbidden for private jobs')
                if '--mode fetch' in cmd:
                    if step.get('id') != 'verified-implementation': raise ValueError('Verified transport identity required')
                    fetched = True
                if '--step ' in cmd and not fetched: raise ValueError('Private execution must follow verified transport')
                if 'store_private_workflow_logs.py' in cmd and (not fetched or '--mode verify' not in cmd): raise ValueError('Private diagnostics require approval verification')
                if step.get('id', '').endswith('report-writer') and (not fetched or "steps.verified-implementation.outcome == 'success'" not in step.get('if', '')):
                    raise ValueError('Report credential requires verified transport')
                if 'pip install' in cmd and ('--require-hashes' not in cmd or '--only-binary=:all:' not in cmd): raise ValueError('Dependency installs require verified wheel hashes')
    return len(paths)
if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if a != '--history']
    print(f'Publisher allowlist passed: {audit(Path(args[0]) if args else Path.cwd(), history="--history" in sys.argv)} files.')
