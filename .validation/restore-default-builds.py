#!/usr/bin/env python3
"""Disposable CI only: verify and restore exact compiled defaults, without rebuilding."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

REPO = 'robertelee78/vox'
RUN = 47273205623
BUILD_SHA = 'e6b0d41a33b70ac8ded3e9ac7052f202e23fd9ab'
BASE = '46370dff37850893a881122c111d4b86dc0c3374'
FORWARD = '208d7a127e48c9bc2f4c83be1bef556d585f21d4'
ARTIFACTS = {
    'raw': (15816010965, 'vox-INELIGIBLE-raw-default-builds-aarch64-apple-darwin',
            '5c29588c8713ce6f8e9016c9e2592e437deacc326abd396af764324c2997c5e1'),
    'recovery': (15816075873, 'vox-INELIGIBLE-notary-recovery-aarch64-apple-darwin',
                 '57d5eb175e263f86830f1d3a08b26f82d4695a5344df1af2371fcf952f97f261'),
}
RAW_FILES = {'source.json', 'ineligible.json', 'unsigned-vox-aarch64-apple-darwin', 'unsigned-Vox.app.zip'}


def require(ok, why):
    if not ok:
        raise SystemExit('APPARATUS / NO RESULT: ' + why)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def gh(path):
    return json.loads(subprocess.check_output(['gh', 'api', path]))


def main():
    require(sys.platform == 'darwin' and os.environ.get('GITHUB_ACTIONS') == 'true',
            'retained inputs may only be restored in the disposable macOS CI job')
    expected = os.environ['EXPECTED_SHA']
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip() == expected,
            'reviewed signing checkout differs')
    run = gh(f'repos/{REPO}/actions/runs/{RUN}')
    require(run['head_sha'] == BUILD_SHA and run['event'] == 'workflow_dispatch'
            and run['status'] == 'completed' and run['conclusion'] == 'failure'
            and run['actor']['login'] == 'robertelee78'
            and run['triggering_actor']['login'] == 'robertelee78',
            'original reviewed build identity/outcome differs')
    temporary = Path(os.environ['RUNNER_TEMP'])
    downloads = temporary / 'verified-retained-downloads'
    downloads.mkdir(mode=0o700)
    archives = {}
    for kind, (aid, name, sha) in ARTIFACTS.items():
        record = gh(f'repos/{REPO}/actions/artifacts/{aid}')
        require(record['name'] == name and not record['expired']
                and record['digest'] == 'sha256:' + sha
                and record['workflow_run']['id'] == RUN,
                'retained artifact identity differs: ' + kind)
        path = downloads / (kind + '.zip')
        with path.open('wb') as out:
            subprocess.run(['gh', 'api', f'repos/{REPO}/actions/artifacts/{aid}/zip'], stdout=out, check=True)
        require(digest(path) == sha, 'retained archive digest differs: ' + kind)
        archives[kind] = path
    with zipfile.ZipFile(archives['recovery']) as z:
        require(not any(Path(i.filename).name == 'notary-submission.json' for i in z.infolist()),
                'the original run may have submitted to Apple; resume its exact submission instead of signing again')
    raw = downloads / 'raw'
    raw.mkdir(mode=0o700)
    required = {v + '/' + n for v in ('normal', 'forward-default') for n in RAW_FILES}
    with zipfile.ZipFile(archives['raw']) as z:
        entries = z.infolist()
        files = [i.filename for i in entries if not i.is_dir()]
        require(set(files) == required and len(files) == len(required)
                and all(i.filename in required or (i.is_dir() and i.file_size == 0
                        and i.filename in ('normal/', 'forward-default/')) for i in entries),
                'raw artifact is not the exact public build-input whitelist')
        z.extractall(raw)
    root = temporary / 'vox-candidates'
    require(not root.exists(), 'candidate restore root already exists')
    for variant, version, sha in (('normal', '0.4.37', BASE), ('forward-default', '0.4.38', FORWARD)):
        incoming = raw / variant
        source = json.loads((incoming / 'source.json').read_text())
        tree = subprocess.check_output(['git', 'rev-parse', sha + '^{tree}'], text=True).strip()
        require(source['base_source_sha'] == sha and source['source_tree'] == tree
                and source['product_base_sha'] == BASE and source['build_workflow_sha'] == BUILD_SHA
                and source['version'] == version and source['features'] == 'default'
                and source['shipping'] is False and source['published'] is False,
                'compiled source provenance differs: ' + variant)
        receipt = json.loads((incoming / 'ineligible.json').read_text())
        require(receipt['install_eligible'] is False
                and digest(incoming / 'unsigned-vox-aarch64-apple-darwin') == receipt['unsigned_cli_sha256']
                and digest(incoming / 'unsigned-Vox.app.zip') == receipt['raw_app_archive_sha256'],
                'compiled input digest differs: ' + variant)
        src = root / 'source' / variant
        out = root / 'output' / variant
        staged = root / 'raw' / variant
        restored = root / 'restored' / variant
        for directory in (src, out, staged, restored):
            directory.mkdir(parents=True, mode=0o700)
        with subprocess.Popen(['git', 'archive', sha], stdout=subprocess.PIPE) as export:
            subprocess.run(['tar', '-xf', '-', '-C', str(src)], stdin=export.stdout, check=True)
            export.stdout.close()
            require(export.wait() == 0, 'immutable source export failed')
        cli = staged / 'unsigned-vox-aarch64-apple-darwin'
        shutil.copy2(incoming / cli.name, cli)
        cli.chmod(0o700)
        with zipfile.ZipFile(incoming / 'unsigned-Vox.app.zip') as z:
            require(z.infolist() and all(not i.filename.startswith('/')
                    and '..' not in Path(i.filename).parts
                    and (i.filename == 'Vox.app' or i.filename.startswith('Vox.app/')) for i in z.infolist()),
                    'raw app archive escapes the compiled product')
        subprocess.run(['/usr/bin/ditto', '-x', '-k', str(incoming / 'unsigned-Vox.app.zip'), str(restored)], check=True)
        app = restored / 'Vox.app'
        require(app.is_dir() and not app.is_symlink(), 'restored app is absent or a link')
        scratch = root / 'scratch' / variant
        scratch.mkdir(parents=True, mode=0o700)
        environment = dict(os.environ, VOX_DATA_DIR=str(scratch / 'data'), VOX_CONFIG_DIR=str(scratch / 'config'))
        actual = subprocess.check_output([str(cli), '--version'], env=environment, text=True).strip()
        require(actual == 'vox ' + version, 'retained compiled version differs: ' + variant)
        source.update(retained_build_run=RUN, signing_workflow_sha=expected, rebuilt=False)
        (out / 'source.json').write_text(json.dumps(source, indent=2) + '\n')
        (out / 'compiled-version.txt').write_text(actual + '\n')
        (out / 'app-build-path.txt').write_text(str(app) + '\n')
    print('Verified exact retained fixed-source default inputs; no Cargo/Xcode build, installation or notarization performed')


if __name__ == '__main__':
    main()
