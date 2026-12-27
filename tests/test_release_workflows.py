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
      retry|retry-foreign)
        touch draft uploaded
        run=123
        if [[ "$SCENARIO" == retry-foreign ]]; then run=124; fi
        printf '[[{"id":27,"tag_name":"v0.1.1","draft":true,"body":"SHA256 %s\\n\\n<!-- Cut release run %s -->"}]]\n' \
          "$DIGEST" "$run" ;;
      interrupted-upload)
        if [[ -e draft ]]; then
          jq -nc --rawfile body notes '[[{id:27,tag_name:env.TAG,draft:true,body:$body}]]'
        else
          echo '[[]]'
        fi ;;
      downgrade) echo '[[{"tag_name":"v0.1.2","draft":false,"prerelease":false}]]' ;;
      *) echo '[[]]' ;;
    esac ;;
  *'/git/refs '*)
    if [[ "$SCENARIO" == collision ]]; then exit 1; fi ;;
  'api -X POST repos/example/gateway/releases '*)
    for field in "$@"; do
      if [[ "$field" == body=* ]]; then printf '%s' "${field#body=}" > notes; fi
    done
    touch draft
    echo '{"id":27}' ;;
  *'/git/ref/tags/'*)
    if [[ "$SCENARIO" == moved && -e promoted ]]; then echo moved; else echo "$SHA"; fi ;;
  'api -X PATCH '*) rm -f draft; touch promoted ;;
  'api -X DELETE repos/example/gateway/releases/assets/43') rm starter ;;
  *'/releases/latest --jq .id') echo 27 ;;
  *'/releases/latest')
    if [[ "$SCENARIO" == swapped ]]; then DIGEST=changed; fi
    printf '{"id":27,"tag_name":"%s","draft":false,"prerelease":false,"assets":[{"id":42,"name":"%s","digest":"sha256:%s"}]}\n' \
      "$TAG" "$FILE" "$DIGEST" ;;
  *'/releases/27')
    draft=false
    if [[ -e draft ]]; then draft=true; fi
    if [[ "$SCENARIO" == replaced ]]; then DIGEST=changed; fi
    assets=$(printf '[{"id":42,"name":"%s","digest":"sha256:%s"}]' "$FILE" "$DIGEST")
    if [[ -e draft && ! -e uploaded ]]; then assets='[]'; fi
    if [[ -e starter ]]; then
      assets=$(printf '[{"id":43,"name":"%s","state":"starter","size":0,"digest":null}]' "$FILE")
    fi
    if [[ ! -e notes ]]; then
      printf 'SHA256 %s\n\n<!-- Cut release run %s -->' "$EXPECTED_DIGEST" "$GITHUB_RUN_ID" > notes
    fi
    jq -nc --argjson draft "$draft" --argjson assets "$assets" --rawfile body notes \
      '{id:27,tag_name:env.TAG,draft:$draft,prerelease:true,assets:$assets,body:$body}' ;;
  *) echo "Unexpected gh call $*" >&2; exit 2 ;;
esac
'''

CURL = r'''#!/bin/bash
set -eu
echo "curl $*" >> calls
[[ "${@: -1}" == "https://uploads.github.com/repos/example/gateway/releases/27/assets?name=$FILE" ]]
read -r header
[[ "$header" == 'header = "Authorization: Bearer fixture-token"' ]]
if [[ "$SCENARIO" == interrupted-upload && "$GITHUB_RUN_ATTEMPT" == 1 ]]; then
  touch starter
  echo '502 Bad Gateway' >&2
  exit 22
fi
touch uploaded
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

    def run_publication(self, workflow, scenario, rerun=False):
        script = textwrap.dedent(workflow.read_text().rsplit('run: |\n', 1)[1])
        with tempfile.TemporaryDirectory() as folder:
            gh = Path(folder) / 'gh'
            gh.write_text(FAKE)
            gh.chmod(0o755)
            curl = Path(folder) / 'curl'
            curl.write_text(CURL)
            curl.chmod(0o755)
            env = dict(PATH=folder + ':/usr/bin:/bin', GH_REPO='example/gateway',
                       TAG='v0.1.1', SHA='a' * 40, DIGEST='b' * 64, FILE='ce-edge-0.1.1.tar.gz',
                       ID='27', COMMIT='a' * 40, SCENARIO=scenario, GH_TOKEN='fixture-token',
                       GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2' if scenario.startswith('retry') else '1')
            env['EXPECTED_DIGEST'] = env['DIGEST']
            expected = [env['TAG'], [[42, env['FILE'], 'sha256:' + env['DIGEST']]]]
            raw = json.dumps(expected, separators=(',', ':')) + '\n'
            env['SNAPSHOT'] = hashlib.sha256(raw.encode()).hexdigest() + '  -'
            proc = subprocess.run(['bash', '-eo', 'pipefail', '-c', script],
                                  cwd=folder, env=env, text=True, capture_output=True)
            if rerun:
                self.assertIn('502 Bad Gateway', proc.stderr)
                self.assertNotEqual(proc.returncode, 0)
                env['GITHUB_RUN_ATTEMPT'] = '2'
                proc = subprocess.run(proc.args, cwd=folder, env=env, text=True, capture_output=True)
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
        create = 'api -X POST repos/example/gateway/releases '
        self.assertIn(create, self.publication(CUT, 'success'))
        for problem in ('draft', 'collision'):
            self.assertNotIn(create, self.publication(CUT, problem))
        self.assertIn(create, self.publication(CUT, 'replaced'))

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
        self.assertNotIn('curl ', calls)

    def test_cut_retry_leaves_another_runs_draft_alone(self):
        proc, calls = self.run_publication(CUT, 'retry-foreign')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Could not identify this run's release", proc.stderr)
        self.assertNotIn('PATCH', calls)
        self.assertNotIn('curl ', calls)

    def test_cut_recovers_from_a_failed_upload_that_left_a_starter_asset(self):
        proc, calls = self.run_publication(CUT, 'interrupted-upload', rerun=True)
        self.assertEqual(proc.returncode, 0, (proc.stderr, calls))
        self.assertEqual(calls.count('api -X POST repos/example/gateway/releases '), 1)
        self.assertEqual(calls.count('api -X DELETE repos/example/gateway/releases/assets/43\n'), 1)
        self.assertEqual(calls.count('curl '), 2)
        self.assertEqual(calls.count('PATCH repos/example/gateway/releases/27 '), 1)
