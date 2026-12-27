"""Exercise the publication guards with a disposable stand-in for gh."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

WORKFLOWS = Path('.github/workflows')
CUT = WORKFLOWS / 'cut-release.yml'
SHIP = WORKFLOWS / 'ship-release.yml'

# Run the actual shell from each workflow. No network or GitHub credentials.
FAKE = r'''#!/bin/bash
set -eu
echo "$*" >> calls
case "$*" in
  *--slurp*)
    case "$SCENARIO" in
      draft) echo '[[{"tag_name":"v0.1.1","draft":true}]]' ;;
      retry) echo '[[{"id":27,"tag_name":"v0.1.1","draft":true,"body":"SHA256 '"$DIGEST"'\n\n<!-- Cut release run 123 -->"}]]' ;;
      downgrade) echo '[[{"tag_name":"v0.1.2","draft":false,"prerelease":false}]]' ;;
      *) echo '[[]]' ;;
    esac ;;
  *'/git/refs '*)
    if [[ "$SCENARIO" == collision ]]; then exit 1; fi ;;
  'release create '*) touch draft ;;
  *'--paginate'*) if [[ "$SCENARIO" != stale ]]; then echo 27; fi ;;
  *'/git/ref/tags/'*)
    if [[ "$SCENARIO" == moved && -e promoted ]]; then echo moved; else echo "$SHA"; fi ;;
  'api -X PATCH '*) rm -f draft; touch promoted ;;
  *'/releases/latest --jq .id') echo 27 ;;
  *'/releases/latest')
    if [[ "$SCENARIO" == swapped ]]; then DIGEST=changed; fi
    printf '{"id":27,"tag_name":"%s","draft":false,"prerelease":false,"assets":[{"id":42,"name":"%s","digest":"sha256:%s"}]}\n' \
      "$TAG" "$FILE" "$DIGEST" ;;
  *'/releases/27')
    draft=false
    if [[ -e draft ]]; then draft=true; fi
    if [[ "$SCENARIO" == replaced ]]; then DIGEST=changed; fi
    printf '{"id":27,"tag_name":"%s","draft":%s,"prerelease":true,"assets":[{"id":42,"name":"%s","digest":"sha256:%s"}]}\n' \
      "$TAG" "$draft" "$FILE" "$DIGEST" ;;
  *) echo "Unexpected gh call $*" >&2; exit 2 ;;
esac
'''


class ReleaseWorkflows(unittest.TestCase):
    def test_manual_writers_only(self):
        for workflow in WORKFLOWS.glob('*.y*ml'):
            text = workflow.read_text()
            if workflow in (CUT, SHIP):
                self.assertIn('workflow_dispatch', text)
                self.assertIn("if: github.ref == 'refs/heads/main'", text)
                prepare, publish = text.split('\n  publish:')
                self.assertNotIn(': write', prepare)
                self.assertEqual(publish.count('contents: write'), 1)
                self.assertNotIn('actions/checkout', publish)
                self.assertNotIn('release upload', publish)
                self.assertNotIn('--clobber', publish)
            else:
                self.assertNotIn(': write', text)
        self.assertIn('actions/attest-build-provenance@', CUT.read_text())
        self.assertIn('gh attestation verify', SHIP.read_text())

    def run_publication(self, workflow, scenario):
        script = textwrap.dedent(workflow.read_text().rsplit('run: |\n', 1)[1])
        with tempfile.TemporaryDirectory() as folder:
            gh = Path(folder) / 'gh'
            gh.write_text(FAKE)
            gh.chmod(0o755)
            env = dict(PATH=folder + ':/usr/bin:/bin', GH_REPO='example/gateway',
                       TAG='v0.1.1', SHA='a' * 40, DIGEST='b' * 64, FILE='ce-edge-0.1.1.tar.gz',
                       ID='27', COMMIT='a' * 40, SCENARIO=scenario, GITHUB_RUN_ID='123',
                       GITHUB_RUN_ATTEMPT='2' if scenario == 'retry' else '1')
            expected = [env['TAG'], [[42, env['FILE'], 'sha256:' + env['DIGEST']]]]
            raw = json.dumps(expected, separators=(',', ':')) + '\n'
            env['SNAPSHOT'] = hashlib.sha256(raw.encode()).hexdigest() + '  -'
            proc = subprocess.run(['bash', '-eo', 'pipefail', '-c', script],
                                  cwd=folder, env=env, text=True, capture_output=True)
            return proc, (Path(folder) / 'calls').read_text()

    def publication(self, workflow, scenario):
        proc, calls = self.run_publication(workflow, scenario)
        self.assertEqual(proc.returncode == 0, scenario == 'success', (proc.stderr, calls))
        self.assertEqual('PATCH' in calls, scenario == 'success')
        return calls

    def test_ship_detects_asset_replaced_during_promotion(self):
        proc, calls = self.run_publication(SHIP, 'swapped')
        self.assertIn('PATCH', calls)
        self.assertIn('releases/latest', calls)
        self.assertNotEqual(proc.returncode, 0)

    def test_ship_rechecks_the_tag_after_promotion(self):
        proc, calls = self.run_publication(SHIP, 'moved')
        self.assertIn('PATCH', calls)
        self.assertEqual(calls.count('/git/ref/tags/'), 2)
        self.assertNotEqual(proc.returncode, 0)

    def test_create_only_and_digest_readback(self):
        self.assertIn('release create', self.publication(CUT, 'success'))
        for problem in ('draft', 'collision'):
            self.assertNotIn('release create', self.publication(CUT, problem))
        self.assertIn('release create', self.publication(CUT, 'replaced'))

    def test_ship_rejects_older_or_changed_release(self):
        self.publication(SHIP, 'success')
        self.publication(SHIP, 'downgrade')
        self.publication(SHIP, 'replaced')

    def test_cut_publishes_when_the_created_draft_is_missing_from_the_list(self):
        proc, calls = self.run_publication(CUT, 'stale')
        self.assertEqual(proc.returncode, 0, (proc.stderr, calls))
        self.assertIn('PATCH repos/example/gateway/releases/27 ', calls)

    def test_cut_retries_its_existing_draft(self):
        proc, calls = self.run_publication(CUT, 'retry')
        self.assertEqual(proc.returncode, 0, (proc.stderr, calls))
        self.assertIn('PATCH repos/example/gateway/releases/27 ', calls)
        self.assertNotIn('api -X POST repos/example/gateway/releases ', calls)
        self.assertNotIn('/git/refs ', calls)
