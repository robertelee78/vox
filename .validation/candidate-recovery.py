#!/usr/bin/env python3
"""Temporary validation apparatus: preserve public signed inputs; never sign or submit on resume."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import zipfile


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def require(ok, why):
    if not ok:
        raise SystemExit('APPARATUS / NO RESULT: ' + why)


def put_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')


def instrument(source, output):
    output.mkdir(parents=True, exist_ok=False)
    helper = Path(__file__).resolve()
    for package, filename, anchor, arguments in (
        ('app', 'sign_notarize_app.sh', 'mkdir -m 0700 "$output_directory"\n',
         '"$helper_log" "$app_identifier" "$cli_identifier" "$helper_sha" "$helper_cdhash"'),
        ('cli', 'sign_notarize_release.sh', 'binary_sha=$(sha256_file "$output_binary")\n',
         '/dev/null "$identifier" "" "" ""'),
    ):
        original = source / 'scripts' / filename
        text = original.read_text()
        require(text.count(anchor) == 1, filename + ' preservation anchor changed')
        call = ('python3 ' + shlex.quote(str(helper)) + ' snapshot ' + package
                + ' "$output_directory" "$submission_archive" "$codesign_log" '
                + arguments + ' "$version" "$target" "$expected_min_macos" "$team_id" "$cdhash" '
                + shlex.quote(digest(original))
                + (' "$input_sha"\n' if package == 'cli' else ' ""\n'))
        changed = text.replace(anchor, anchor + call, 1)
        target = output / filename
        target.write_text(changed)
        target.chmod(0o700)
        patch = ''.join(difflib.unified_diff(text.splitlines(True), changed.splitlines(True),
                                           fromfile='product/scripts/' + filename,
                                           tofile='apparatus/' + filename))
        (output / (filename + '.patch')).write_text(patch)
        put_json(output / (filename + '.provenance.json'), {
            'kind': 'temporary-signer-observation-only-instrumentation',
            'original_sha256': digest(original), 'instrumented_sha256': digest(target),
            'helper_sha256': digest(helper), 'changes': 'One snapshot call after public signed input exists, before submit/wait. No signing, trust, Accepted, staple or cleanup change.',
        })


def snapshot(args):
    (package, out, archive, codesign, helper_log, identifier, cli_identifier,
     helper_sha, helper_cdhash, version, target, minimum, team, cdhash, signer_sha, input_sha) = args
    out, archive, codesign, helper_log = map(Path, (out, archive, codesign, helper_log))
    require(package in ('app', 'cli'), 'unknown signing package')
    require(re.fullmatch(r'\d+\.\d+\.\d+', version) and target == 'aarch64-apple-darwin', 'unexpected product version/target')
    # The only recursive bytes exported are the already-signed product submission archive.
    # Credential directories, keychains, environment and unfiltered filesystem trees are excluded.
    with zipfile.ZipFile(archive) as contents:
        names = contents.namelist()
        if package == 'cli':
            root = archive.parent.name
            signed = root + '/vox-aarch64-apple-darwin'
            allowed = {root + '/', signed, root + '/._vox-aarch64-apple-darwin'}
            confined = signed in names and set(names) <= allowed
        else:
            confined = all(name == 'Vox.app' or name.startswith('Vox.app/') for name in names)
        require(names and confined
                and all(not name.startswith('/') and '..' not in Path(name).parts for name in names),
                'submission archive is not confined to the signed product: ' + repr(names[:8]))
    recovery = out / 'recovery'
    recovery.mkdir(mode=0o700)
    shutil.copy2(archive, recovery / 'notary-input.zip')
    shutil.copy2(codesign, recovery / 'codesign.txt')
    if package == 'app':
        shutil.copy2(helper_log, recovery / 'helper-codesign.txt')
    source = json.loads((out.parent / 'source.json').read_text())
    require(source['features'] == 'default' and source['published'] is False and source['version'] == version,
            'source is not the selected nonpublishing default candidate/version')
    put_json(recovery / 'manifest.json', {
        'kind': 'vox.nonshipping.incomplete-notary-recovery', 'install_eligible': False,
        'package': package, 'version': version, 'target': target, 'minimum_macos': minimum,
        'archive_root': archive.parent.name if package == 'cli' else None,
        'identifier': identifier, 'cli_identifier': cli_identifier, 'team_id': team,
        'cdhash': cdhash, 'helper_sha256': helper_sha, 'helper_cdhash': helper_cdhash,
        'unsigned_input_sha256': input_sha,
        'submission_archive_sha256': digest(archive), 'codesign_sha256': digest(codesign),
        'helper_codesign_sha256': digest(helper_log) if package == 'app' else None,
        'original_signer_sha256': signer_sha, 'recovery_helper_sha256': digest(Path(__file__)),
        'source': source,
        'note': 'Exact signed pre-notary bytes only. Not an accepted/stapled release; never install this archive. Resume the sibling recorded submission ID without re-signing or re-submitting.',
    })


def resume(source, recovery, output):
    manifest = json.loads((recovery / 'manifest.json').read_text())
    require(manifest.get('kind') == 'vox.nonshipping.incomplete-notary-recovery'
            and manifest.get('install_eligible') is False, 'invalid recovery package')
    package = manifest['package']
    require(package in ('app', 'cli'), 'unknown recovery package')
    archive_root = manifest.get('archive_root')
    require(package != 'cli' or (isinstance(archive_root, str)
            and re.fullmatch(r'vox-apple-release-secrets\.[A-Za-z0-9]+', archive_root)),
            'invalid original CLI archive root')
    filename = 'sign_notarize_app.sh' if package == 'app' else 'sign_notarize_release.sh'
    original = source / 'scripts' / filename
    require(digest(original) == manifest['original_signer_sha256'], 'immutable product signer differs')
    require(digest(Path(__file__)) == manifest['recovery_helper_sha256'], 'reviewed recovery helper differs')
    for name, key in [('notary-input.zip', 'submission_archive_sha256'), ('codesign.txt', 'codesign_sha256')]:
        require(digest(recovery / name) == manifest[key], name + ' differs from signed snapshot')
    if package == 'app':
        require(digest(recovery / 'helper-codesign.txt') == manifest['helper_codesign_sha256'], 'helper signature observation differs')
    submission = recovery.parent / 'notary-submission.json'
    submission_id = json.loads(submission.read_text())['id']
    require(re.fullmatch(r'[0-9a-fA-F-]{36}', submission_id), 'original submission ID unavailable')
    require(not output.exists() and output.is_absolute(), 'resume output must be a new absolute directory')
    require(manifest['target'] == 'aarch64-apple-darwin'
            and re.fullmatch(r'\d+\.\d+\.\d+', manifest['version']), 'invalid original version/target')
    require(manifest['source']['features'] == 'default' and manifest['source']['published'] is False,
            'original source is not the selected default nonpublishing candidate')
    # Resume reuses the exact original post-wait verifier/receipt emitter, byte for byte.
    # It has no codesign --sign, credential import, notary submit or product build action.
    original_text = original.read_text()
    anchor = 'jq -e --arg submission_id "$submission_id" \\\n'
    require(original_text.count(anchor) == 1, 'original post-wait verifier anchor changed')
    finalizer = anchor + original_text.split(anchor, 1)[1]
    require('notarytool submit' not in finalizer and '--sign ' not in finalizer,
            'resume finalizer unexpectedly signs or submits')
    output.mkdir(mode=0o700)
    shutil.copy2(submission, output / 'notary-submission.json')
    with tempfile.TemporaryDirectory(prefix='vox-notary-resume-') as work:
        work = Path(work)
        # Bash creates/removes only the API-key file here; no signing credential is required.
        values = {
            'work': str(work), 'output_directory': str(output), 'version': manifest['version'],
            'target': manifest['target'], 'expected_min_macos': manifest['minimum_macos'],
            'minimum_macos': manifest['minimum_macos'],
            'team_id': manifest['team_id'], 'cdhash': manifest['cdhash'],
            'app_identifier': manifest['identifier'], 'cli_identifier': manifest['cli_identifier'],
            'identifier': manifest['identifier'], 'helper_sha': manifest['helper_sha256'],
            'helper_cdhash': manifest['helper_cdhash'], 'helper_rel': 'Contents/Helpers/vox',
            'archive_sha': manifest['submission_archive_sha256'], 'submission_id': submission_id,
            'asset_name': ('Vox-' + manifest['version'] + '-aarch64-apple-darwin.zip') if package == 'app' else 'vox-aarch64-apple-darwin',
            'submission_json': str(output / 'notary-submission.json'), 'notary_wait': str(output / 'notary-wait.json'),
            'notary_log': str(work / 'notary-log.json'), 'codesign_log': str(work / 'codesign.txt'),
            'helper_log': str(work / 'helper-codesign.txt'), 'staple_log': str(work / 'staple.txt'),
            'notarization_check_log': str(work / 'notarization-check.txt'),
            'candidate': str(work / 'Vox.app') if package == 'app' else str(work / archive_root / 'vox-aarch64-apple-darwin'),
        }
        for name in ('codesign.txt', 'helper-codesign.txt'):
            if (recovery / name).exists():
                shutil.copy2(recovery / name, work / name)
        subprocess.run(['/usr/bin/ditto', '-x', '-k', str(recovery / 'notary-input.zip'), str(work)], check=True)
        script = '#!/bin/bash\nset -euo pipefail\numask 077\n'
        script += '\n'.join(name + '=' + shlex.quote(value) for name, value in values.items()) + '\n'
        script += '''fail() { echo "notary resume: $*" >&2; exit 1; }
sha256_file() { shasum -a 256 "$1" | awk '{print $1}'; }
: "${APPLE_NOTARY_KEY_P8_BASE64:?}" "${APPLE_NOTARY_KEY_ID:?}" "${APPLE_NOTARY_ISSUER_ID:?}"
notary_key="$work/notary-key.p8"
trap 'rm -f "$notary_key"' EXIT
printf '%s' "$APPLE_NOTARY_KEY_P8_BASE64" | /usr/bin/base64 -D > "$notary_key"
notary_key_id=$APPLE_NOTARY_KEY_ID; notary_issuer_id=$APPLE_NOTARY_ISSUER_ID
unset APPLE_NOTARY_KEY_P8_BASE64 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID
/usr/bin/codesign --verify --strict --deep "$candidate"
actual_cdhash=$(/usr/bin/codesign --display --verbose=4 "$candidate" 2>&1 | sed -n 's/^CDHash=//p')
[[ $actual_cdhash == "$cdhash" ]] || fail 'restored signed product CDHash differs'
'''
        if package == 'app':
            script += '''[[ $(sha256_file "$candidate/$helper_rel") == "$helper_sha" ]] || fail 'restored signed helper digest differs'
actual_helper=$(/usr/bin/codesign --display --verbose=4 "$candidate/$helper_rel" 2>&1 | sed -n 's/^CDHash=//p')
[[ $actual_helper == "$helper_cdhash" ]] || fail 'restored signed helper CDHash differs'
'''
        else:
            script += '''output_binary="$output_directory/$asset_name"
cp "$candidate" "$output_binary"; chmod 0555 "$output_binary"
binary_size=$(stat -f '%z' "$output_binary"); binary_sha=$(sha256_file "$output_binary")
'''
            script += 'input_sha=' + shlex.quote(manifest['unsigned_input_sha256']) + '\n'
        script += '''/usr/bin/xcrun notarytool wait "$submission_id" --key "$notary_key" --key-id "$notary_key_id" --issuer "$notary_issuer_id" --timeout 30m --output-format json > "$notary_wait"
'''
        script += finalizer
        path = work / 'resume.sh'
        path.write_text(script)
        subprocess.run(['/bin/bash', str(path)], check=True)
    put_json(output / 'resume-provenance.json', {'kind': 'original-submission-resume', 'submission_id': submission_id,
             'original_source': manifest['source'], 'original_signer_sha256': manifest['original_signer_sha256'],
             'original_submission_archive_sha256': manifest['submission_archive_sha256'], 'resigned': False, 'resubmitted': False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('instrument'); p.add_argument('source', type=Path); p.add_argument('output', type=Path)
    p = sub.add_parser('snapshot'); p.add_argument('fields', nargs=16)
    p = sub.add_parser('resume'); p.add_argument('source', type=Path); p.add_argument('recovery', type=Path); p.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.action == 'instrument': instrument(args.source.resolve(), args.output.resolve())
    elif args.action == 'snapshot': snapshot(args.fields)
    else: resume(args.source.resolve(), args.recovery.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
