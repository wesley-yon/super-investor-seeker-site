import contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest  # noqa: E401
from pathlib import Path
from unittest.mock import patch

try:
    from scripts import publisher_bootstrap as b
except ImportError:
    import bootstrap as b

_RSA_KEY = None


def _seal(env, sha):
    global _RSA_KEY
    if _RSA_KEY is None:
        _RSA_KEY = b.quiet(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048']).decode()
    sealed = env | {'SIS_PIN_PRIVATE_KEY': _RSA_KEY}
    return sealed, b.base64.urlsafe_b64encode(b.crypt_pin(b.pin_message(sealed, sha), _RSA_KEY)).decode()


def _base_env(root, **extra):
    env = dict(os.environ, RUNNER_TEMP=str(root), GITHUB_OUTPUT=str(root / 'output'),
               GITHUB_ENV=str(root / 'env'), GITHUB_REF='refs/heads/main', **extra)
    for k in ('RUNNER_DEBUG', 'ACTIONS_STEP_DEBUG', 'ACTIONS_RUNNER_DEBUG', 'SIS_IMPLEMENTATION_PIN'):
        env.pop(k, None)
    return env


class PublisherBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.specs = self.root / '.private-workflow-steps'
        self.specs.mkdir()
        self.output, self.environment = self.root / 'output', self.root / 'env'
        self.env = _base_env(self.root, GITHUB_JOB='test')
        for name, kw in (('verify_checkout', {'return_value': 'a' * 40}),
                         ('read_spec', {'side_effect': lambda r, k: json.loads((r / '.private-workflow-steps' / f'{k}.json').read_text())})):
            p = patch.object(b, name, **kw)
            self.addCleanup(p.stop)
            p.start()

    def _run(self, cmd, env=None, **extra):
        (self.specs / 'fixture.job.0.json').write_text(json.dumps({'run': cmd, **extra}))
        with contextlib.redirect_stdout(out := io.StringIO()):
            return b.execute(self.root, 'fixture.job.0', env or self.env), out.getvalue()

    def test_private_logs_redaction_and_uncontracted_metadata(self):
        secret = 'PRIVATE_SENTINEL_9eae881cb'
        code, pub = self._run(f'echo "{secret}"; echo "::error::{secret}" >&2; echo "{secret}" >> "$GITHUB_STEP_SUMMARY"; exit 17')
        log = self.root / 'private-step-logs/test/fixture.job.0.log'
        self.assertTrue(code == 17 and secret not in pub and secret in log.read_text() and not self.output.exists())
        auth = b.authorize_git({'SIS_CODE_READ_TOKEN': 'private-credential'})
        self.assertTrue('SIS_CODE_READ_TOKEN' not in auth and auth['GIT_CONFIG_COUNT'] == '1' and auth['GIT_TERMINAL_PROMPT'] == '0')
        self.assertEqual(self._run('echo "$TEST_SECRET"; echo "unsafe" >> "$GITHUB_PATH"; echo "unsafe" >> "$GITHUB_STATE"',
                                   self.env | {'TEST_SECRET': 'secret-12345678'})[0], 0)
        self.assertEqual(log.read_text(), '[REDACTED]\n')
        self.assertEqual(self._run('echo "unused_private_field=PRIVATE_SENTINEL" >> "$GITHUB_OUTPUT"')[0], 0)
        self.assertFalse(self.output.exists())
        self.assertRaises(ValueError, self._run, 'echo "unused_private_field=PRIVATE_SENTINEL" >> "$GITHUB_OUTPUT"', **{'relay-output': True})

    def test_metadata_relay_contracts_and_targeted_flags(self):
        path = self.root / 'metadata'
        for bad in ('unexpected=PRIVATE_SENTINEL', 'dataset_id=PRIVATE_SENTINEL', 'PATH=/tmp/evil',
                    'deploy_needed=true\n::error::PRIVATE_SENTINEL', 'site_changed<<EOF\ntrue\nEOF'):
            path.write_text(bad)
            self.assertRaises(ValueError, b.relay, path, self.output)
        self.assertFalse(self.output.exists())
        path.write_text(f'code_sha={"a" * 40}\nsite_changed=true\ndataset_id={(digest := "b" * 64)}\n')
        b.relay(path, self.output)
        self.assertTrue('a' * 40 not in (out := self.output.read_text()) and 'site_changed=true' in out)
        self.output.unlink()
        cmd = f'echo "insider_manifest_sha256={digest}" >> "$GITHUB_OUTPUT"; echo "migration_only=false" >> "$GITHUB_OUTPUT"; echo "targeted_cik=true" >> "$GITHUB_OUTPUT"'
        self.assertEqual(self._run(cmd, **{'relay-output': True, 'output-keys': ['insider_manifest_sha256', 'migration_only', 'targeted_cik']})[0], 0)
        self.assertEqual(self.output.read_text(), f'insider_manifest_sha256={digest}\nmigration_only=false\ntargeted_cik=true\n')
        self.output.unlink()
        path.write_text('migration_only=false\ntargeted_cik=false\n')
        b.relay(path, self.output, keys=['migration_only', 'targeted_cik'])
        self.assertEqual(self.output.read_text(), 'migration_only=false\ntargeted_cik=false\n')
        self.output.unlink()
        for key, bads in (('insider_manifest_sha256', ('private-value', 'b' * 40, 'b' * 65, 'B' * 64)),
                          ('targeted_cik', ('', '320193', '1', 'False', 'PRIVATE_SENTINEL'))):
            for bad in bads:
                path.write_text(f'{key}={bad}\n')
                self.assertRaises(ValueError, b.relay, path, self.output, keys=[key])
                self.assertFalse(self.output.exists())

    def test_env_debug_branch_cli_and_pin_roundtrip(self):
        (path := self.root / 'metadata').write_text('ARTIFACT_DIR=/etc/private\n')
        self.assertRaises(ValueError, b.relay, path, self.environment, environment=True, env=self.env)
        for bad_env in ({'RUNNER_DEBUG': '1'}, {'ACTIONS_STEP_DEBUG': 'true'}, {'GITHUB_REF': 'refs/pull/1/merge'}):
            self.assertRaises(ValueError, self._run, 'touch should-not-exist', self.env | bad_env)
        self.assertFalse((self.root / 'should-not-exist').exists())
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['bootstrap.py', '--root', str(self.root), '--step', 'fixture.job.999']), \
             patch.dict(os.environ, self.env, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = b.main()
        self.assertTrue(rc == 1 and str(self.root) not in out.getvalue() + err.getvalue() and 'Traceback' not in out.getvalue() + err.getvalue())
        env, pin = _seal(self.env | {'GITHUB_RUN_ID': '123', 'SIS_IMPLEMENTATION_REPOSITORY': 'wesley-yon/super-investor-seeker-migration'}, 'a' * 40)
        self.assertTrue(b.unseal(env, pin) == 'a' * 40 and 'a' * 40 not in pin)
        for changed in (env | {'GITHUB_RUN_ID': '124'}, env | {'SIS_IMPLEMENTATION_REPOSITORY': 'wesley-yon/super-investor-seeker'}):
            self.assertRaises(ValueError, b.unseal, changed, pin)
        self.assertRaises(ValueError, b.unseal, env, ('A' if pin[0] != 'A' else 'B') + pin[1:])

    @unittest.skipUnless(shutil.which('timeout'), 'GNU timeout is required')
    def test_prepare_timeout_retains_redacted_private_progress_and_failure_receipt(self):
        secret = 'PRIVATE_TIMEOUT_SENTINEL_9eae881cb'
        code, pub = self._run("timeout --signal=TERM --kill-after=1s 0.08s bash -c 'echo phase-start; echo \"$TEST_SECRET\"; sleep 2'",
                              self.env | {'TEST_SECRET': secret})
        logs = self.root / 'private-step-logs/test'
        priv = (logs / 'fixture.job.0.log').read_text()
        self.assertTrue(code == 124 and secret not in pub and 'phase-start' not in pub
                        and 'phase-start' in priv and '[REDACTED]' in priv and secret not in priv
                        and json.loads((logs / 'fixture.job.0.receipt.json').read_text())['exit_code'] == 124
                        and not self.output.exists())


class ApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tpl = tempfile.TemporaryDirectory()
        cls._tpl_root = Path(cls._tpl.name) / 'implementation'
        (cls._tpl_root / '.private-workflow-steps').mkdir(parents=True)
        (cls._tpl_root / '.private-workflow-steps/fixture.job.0.json').write_text('{"run": "echo approved > executed"}')
        for cmd in (('init', '-q'), ('config', 'user.name', 'Fix'), ('config', 'user.email', 'f@e.invalid'), ('add', '.'), ('commit', '-q', '-m', 'ok')):
            subprocess.check_call(['git', '-C', str(cls._tpl_root), *cmd])
        cls._sha = subprocess.check_output(['git', '-C', str(cls._tpl_root), 'rev-parse', 'HEAD'], text=True).strip()

    @classmethod
    def tearDownClass(cls):
        cls._tpl.cleanup()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder, self.sha, self.repo = Path(tmp.name), self._sha, 'wesley-yon/super-investor-seeker'
        self.root = self.folder / 'implementation'
        shutil.copytree(self._tpl_root, self.root)
        self.env = _base_env(self.folder, SIS_IMPLEMENTATION_REPOSITORY=self.repo, GITHUB_RUN_ID='42', GITHUB_JOB='approval-test')
        self.policy = self.folder / 'implementation-approval.json'
        self.policy.write_text(json.dumps(b.approval_record(self.repo, self.sha)))
        p = patch.object(b, 'APPROVAL_PATH', self.policy)
        self.addCleanup(p.stop)
        p.start()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args], text=True)

    def test_approved_dirty_untracked_and_policy_guards(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(b.execute(self.root, 'fixture.job.0', self.env), 0)
        self.assertEqual((self.root / 'executed').read_text(), 'approved\n')
        (self.root / 'executed').unlink()
        (spec := self.root / '.private-workflow-steps/fixture.job.0.json').write_text(json.dumps({'run': 'touch executed'}))
        self.assertRaisesRegex(ValueError, 'tracked modifications', b.execute, self.root, 'fixture.job.0', self.env)
        self.git('restore', '.')
        (spec.parent / 'untracked.job.0.json').write_text(json.dumps({'run': 'touch executed'}))
        self.assertRaises(ValueError, b.execute, self.root, 'untracked.job.0', self.env)
        self.git('commit', '--quiet', '--allow-empty', '-m', 'Unreviewed revision')
        self.assertRaisesRegex(ValueError, 'not approved', b.execute, self.root, 'fixture.job.0', self.env)
        original, record = self.policy.read_text(), b.approval_record(self.repo, self.sha)
        self.assertTrue(not (self.root / 'executed').exists() and self.sha not in json.dumps(record)
                        and record['commit_sha256'] != b.revision_digest(self.repo + '-migration', self.sha))
        self.git('reset', '--hard', '--quiet', self.sha)
        self.assertEqual(b.verify_checkout(self.root, self.env | {'SIS_APPROVED_SHA': 'b' * 40}), self.sha)
        env = self.env | {'SIS_CODE_READ_TOKEN': 'fixture-read-token', 'SIS_PIN_PRIVATE_KEY': 'fixture-key'}
        for sha in (self.sha, 'b' * 40):
            with patch.object(b.urllib.request, 'urlopen') as req, patch.object(b, 'crypt_pin', return_value=b'sealed'):
                req.return_value.__enter__.return_value = io.StringIO(json.dumps({'sha': sha}))
                if sha == self.sha:
                    with contextlib.redirect_stdout(io.StringIO()):
                        b.resolve(env)
                else:
                    self.assertRaisesRegex(ValueError, 'not approved', b.resolve, env)
                self.assertTrue(req.call_args.args[0].full_url.endswith('/commits/' + record['ref'].removeprefix('refs/tags/')))
        with patch.object(b, 'unseal', return_value='b' * 40), patch.object(b, 'authorize_git') as creds:
            self.assertRaisesRegex(ValueError, 'not approved', b.resolve, self.env | {'SIS_IMPLEMENTATION_PIN': 'pin'})
            self.assertRaisesRegex(ValueError, 'not approved', b.fetch, self.folder / 'rejected', self.env | {'SIS_IMPLEMENTATION_PIN': 'pin'})
            creds.assert_not_called()
        for bad in ({'version': 1, 'repository': self.repo, 'ref': '', 'commit_sha256': ''},
                    json.loads(original) | {'ref': 'refs/heads/main'}, json.loads(original) | {'repository': 'attacker/repo'}):
            self.policy.write_text(json.dumps(bad))
            self.assertRaises(ValueError, b.approved, self.env, self.sha)
        self.policy.unlink()
        self.assertRaises(FileNotFoundError, b.approved, self.env, self.sha)
        (other := self.folder / 'other.json').write_text(original)
        self.policy.symlink_to(other)
        self.assertRaisesRegex(ValueError, 'symlink', b.verify_checkout, self.root, self.env)

    def test_sealed_fetch_success_retry_and_safe_exhaustion(self):
        env, pin = _seal(self.env | {'SIS_CODE_READ_TOKEN': 'read-fixture-credential'}, self.sha)
        real_quiet = b.quiet
        for name, fails in (('fetched', 0), ('retried', 2), ('failed', 3)):
            attempts, target, out = [], self.folder / name, io.StringIO()
            def origin(args, fails=fails, attempts=attempts, target=target, **kw):
                if args[3:6] == ['remote', 'add', 'origin']:
                    args = [*args[:-1], str(self.root)]
                if 'fetch' in args:
                    attempts.append(args[-1])
                    if len(attempts) <= fails:
                        raise ValueError('secret provider response')
                if fails and args[0] == 'git':
                    return (str(target.resolve()).encode() + b'\n') if '--show-toplevel' in args else ((self.sha.encode() + b'\n') if 'HEAD' in args else b'')
                return real_quiet(args, **kw)
            with patch.object(b, 'quiet', side_effect=origin), patch.object(b.time, 'sleep'), contextlib.redirect_stdout(out):
                if fails == 3:
                    with self.assertRaises(b.PrivateFetchError) as err:
                        b.fetch(target, env | {'SIS_IMPLEMENTATION_PIN': pin})
                    self.assertTrue(attempts == [self.sha] * 3 and self.sha not in str(err.exception) and 'secret' not in str(err.exception))
                    continue
                b.fetch(target, env | {'SIS_IMPLEMENTATION_PIN': pin})
                self.assertEqual(attempts, [self.sha] * (fails + 1))
                if not fails:
                    self.assertTrue(b.execute(target, 'fixture.job.0', self.env) == 0 and (target / 'executed').read_text() == 'approved\n'
                                    and self.sha not in out.getvalue() and 'read-fixture-credential' not in (target / '.git/config').read_text())


if __name__ == '__main__':
    unittest.main()
