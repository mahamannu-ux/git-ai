#!/usr/bin/env python3
"""Package control-flow tests use stubs; NativeSigning uses real Apple tools."""
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / 'packaging/macos/prepare-package.sh'
BUILD = ROOT / 'packaging/macos/build-pkg.sh'

STUB = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, sys, tarfile
name = pathlib.Path(sys.argv[0]).name
a = sys.argv[1:]
with open(os.environ['TOOL_LOG'], 'a') as f: f.write(json.dumps([name] + a) + '\n')
if os.environ.get('FAIL_TOOL') == name: sys.exit(1)
if os.environ.get('FAIL_CALL') == ':'.join([name] + a[:2]): sys.exit(1)
if name == 'codesign':
    p = pathlib.Path(a[-1])
    if '--sign' in a:
        p.write_bytes(p.read_bytes() + (b'\nSIGNED_RUNTIME\n' if a[a.index('--sign') + 1] == '-' else b'\nSIGNED_DEVELOPER_RUNTIME\n'))
    elif '--verify' in a:
        sys.exit(0 if p.read_bytes().endswith((b'\nSIGNED_RUNTIME\n', b'\nSIGNED_DEVELOPER_RUNTIME\n')) else 1)
    else:
        print('CodeDirectory v=20500 size=100 flags=' + ('0x0(none)' if os.environ.get('NO_RUNTIME') else '0x10000(runtime)') + ' hashes=1')
        if p.read_bytes().endswith(b'\nSIGNED_DEVELOPER_RUNTIME\n'):
            if not os.environ.get('NO_AUTHORITY'): print('Authority=Developer ID Application: fixture')
            if not os.environ.get('NO_TIMESTAMP'): print('Timestamp=fixture')
        else: print('Signature=adhoc')
elif name == 'lipo':
    arch = 'arm64' if b'ARM64' in pathlib.Path(a[0]).read_bytes() else 'x86_64'
    print(arch)
elif name == 'pkgbuild':
    scripts = pathlib.Path(a[a.index('--scripts') + 1])
    if os.environ.get('RACE_OUTPUT'):
        race = pathlib.Path(os.environ['RACE_OUTPUT'])
        race.mkdir()
        (race / 'sentinel').write_text('preserve')
    if os.environ.get('TAMPER_PKG'): (scripts / 'git-ai').write_bytes(b'tampered')
    with tarfile.open(a[-1], 'w') as t: t.add(scripts, arcname='Scripts')
elif name == 'xcrun' and 'submit' in a:
    print(json.dumps({'status': os.environ.get('NOTARY_STATUS', 'Accepted')}))
elif name == 'productsign': shutil.copyfile(a[-2], a[-1])
elif name == 'pkgutil' and a[0] == '--expand':
    pathlib.Path(a[2]).mkdir()
    with tarfile.open(a[1]) as t: t.extractall(a[2])
'''


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


class PackageFixture:
    """Synthetic public inputs; no real Endpoint or identity is used."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='task9f4b spaces ')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.binary = self.base / 'input git-ai'
        self.binary.write_bytes(b'MACHO_X64')
        self.numbat = self.base / 'numbat_vtest_darwin_amd64'
        self.numbat.mkdir()
        for name in ['numbat', 'LICENSE', 'THIRD_PARTY_LICENSES.txt', 'PROVENANCE.txt']:
            (self.numbat / name).write_bytes(b'MACHO_X64' if name == 'numbat' else b'notice\n')
        self.pin()
        self.trust = self.base / 'public trust'
        self.trust.mkdir()
        (self.trust / 'root.json').write_text('{}')
        self.output = self.base / 'output space.pkg'
        self.tools = self.base / 'tools'
        self.tools.mkdir()
        for name in ['codesign', 'lipo', 'pkgbuild', 'productsign', 'pkgutil', 'xcrun', 'spctl']:
            p = self.tools / name
            p.write_text(STUB)
            p.chmod(0o755)
        self.log = self.base / 'tools.log'
        self.env = dict(os.environ, PATH=str(self.tools) + ':' + os.environ['PATH'], TOOL_LOG=str(self.log), LC_ALL='C', LANG='C')
        for key in list(self.env):
            if key.startswith('APPLE_'): del self.env[key]

    def pin(self):
        (self.base / 'SHA256SUMS').write_text(digest(self.numbat / 'numbat') + '  ' + self.numbat.name + '/numbat\n')

    def args(self):
        return ['--binary', str(self.binary), '--numbat-dir', str(self.numbat), '--trust-dir', str(self.trust),
                '--arch', 'x64', '--version', '1.6.19', '--output', str(self.output)]

    def run_package(self, *extra, legacy=False):
        return subprocess.run(['bash', str(BUILD if legacy else WRAPPER)] + self.args() + list(extra),
                              env=self.env, text=True, capture_output=True)

    def calls(self):
        import json
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def developer(self):
        self.env.update(APPLE_DEVELOPER_ID_APPLICATION_IDENTITY='application selector',
                        APPLE_DEVELOPER_ID_INSTALLER_IDENTITY='installer selector',
                        APPLE_APPLICATION_KEYCHAIN='/selector with spaces/keychain')



class PackageTests(PackageFixture, unittest.TestCase):
    def test_adhoc_isolated_staged_runtime_and_checksums(self):
        self.developer()  # Ambient certificate configuration must have no effect.
        before = {p: digest(p) for p in [self.binary] + list(self.numbat.iterdir())}
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('package_status=adhoc_hardened_unsigned_installer', r.stdout)
        self.assertIn('notarization=not_run', r.stdout)
        self.assertEqual(before, {p: digest(p) for p in before})
        signing = [c for c in self.calls() if c[0] == 'codesign' and '--sign' in c]
        self.assertEqual(len(signing), 2)
        self.assertEqual({Path(c[-1]).name for c in signing}, {'git-ai', 'numbat'})
        for c in signing:
            self.assertIn('--timestamp=none', c)
            self.assertEqual(c[c.index('--sign') + 1], '-')
            self.assertEqual(c[c.index('--options') + 1], 'runtime')
            self.assertNotIn('--keychain', c)
            self.assertNotIn(str(self.binary), c)
        self.assertEqual(len({c[c.index('--identifier') + 1] for c in signing}), 2)
        self.assertFalse(any(c[0] in ['productsign', 'xcrun', 'spctl'] for c in self.calls()))
        import tarfile
        with tarfile.open(self.output) as t:
            git = t.extractfile('Scripts/git-ai').read()
            numbat = t.extractfile('Scripts/numbat').read()
            sums = t.extractfile('Scripts/COMPONENT-SHA256SUMS').read().decode()
            for name, data in [('git-ai', git), ('numbat', numbat)]:
                self.assertIn(hashlib.sha256(data).hexdigest() + '  ' + name, sums)
            self.assertIn(digest(self.numbat / 'numbat'), t.extractfile('Scripts/PROVENANCE.txt').read().decode())
            self.assertIn(hashlib.sha256(numbat).hexdigest(), t.extractfile('Scripts/SHA256SUMS').read().decode())

    def test_invalid_arguments_do_not_call_tools(self):
        cases = [[], ['--signing-mode', 'bad'], ['--signing-mode', 'adhoc', '--notarize'],
                 ['--signing-mode', 'adhoc', '--notary-profile', 'unused'],
                 ['--signing-mode', 'developer-id', '--notarize'], ['--signing-mode'],
                 ['--signing-mode', 'adhoc', '--unknown'], ['--signing-mode', 'adhoc', '--binary']]
        for case in cases:
            with self.subTest(case=case):
                r = self.run_package(*case)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.calls(), [])

    def test_missing_developer_identities_fail_closed(self):
        for app, installer in [(False, False), (True, False), (False, True)]:
            with self.subTest(app=app, installer=installer):
                self.env['APPLE_DEVELOPER_ID_APPLICATION_IDENTITY'] = 'selector' if app else ''
                self.env['APPLE_DEVELOPER_ID_INSTALLER_IDENTITY'] = 'selector' if installer else ''
                r = self.run_package('--signing-mode', 'developer-id')
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(self.calls(), [])

    def test_bad_pin_and_architecture_rejected_before_signing(self):
        (self.numbat / 'numbat').write_bytes(b'changed')
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(any('--sign' in c for c in self.calls()))
        self.pin()
        self.binary.write_bytes(b'MACHO_ARM64')
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(any('--sign' in c for c in self.calls()))

    def test_unsafe_output_is_preserved(self):
        for output in [self.base, self.binary, self.numbat / 'new.pkg', self.trust / 'new.pkg', self.base / '..']:
            with self.subTest(output=output):
                r = self.run_package('--signing-mode', 'adhoc', '--output', str(output))
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue(self.binary.exists())
                self.assertEqual(self.calls(), [])
        self.output.symlink_to(self.binary)
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.binary.read_bytes(), b'MACHO_X64')

    def test_command_failures_and_packaged_tamper_fail_closed(self):
        for tool in ['codesign', 'lipo', 'pkgbuild', 'pkgutil']:
            with self.subTest(tool=tool):
                self.env['FAIL_TOOL'] = tool
                r = self.run_package('--signing-mode', 'adhoc')
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertNotIn('package_status=', r.stdout)
        self.env.pop('FAIL_TOOL')
        self.env['TAMPER_PKG'] = '1'
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_developer_notarization_is_explicit_and_fail_closed(self):
        self.developer()
        r = self.run_package('--signing-mode', 'developer-id')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('package_status=developer_id_not_notarized', r.stdout)
        self.assertFalse(any(c[0] == 'xcrun' for c in self.calls()))
        for c in [c for c in self.calls() if c[0] == 'codesign' and '--sign' in c]:
            self.assertIn('--timestamp', c)
            self.assertIn('--keychain', c)
        self.output.unlink()
        self.log.unlink()
        r = self.run_package('--signing-mode', 'developer-id', '--notarize', '--notary-profile', 'preexisting profile')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('notarization=accepted_stapled_validated', r.stdout)
        calls = self.calls()
        self.assertTrue(any(c[0] == 'xcrun' and 'submit' in c and '--wait' in c and '--keychain-profile' in c for c in calls))
        self.assertTrue(any(c[0] == 'xcrun' and 'validate' in c for c in calls))
        self.assertEqual(len([c for c in calls if c[0] == 'spctl']), 3)
        self.output.unlink()
        for tool in ['productsign', 'pkgutil', 'xcrun', 'spctl']:
            self.env['FAIL_TOOL'] = tool
            r = self.run_package('--signing-mode', 'developer-id', '--notarize', '--notary-profile', 'profile')
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(self.output.exists())
            self.assertNotIn('package_status=', r.stdout)

    def test_verification_and_inspection_command_failures(self):
        for call in ['codesign:--verify:--strict', 'codesign:-d:--verbose=4']:
            with self.subTest(call=call):
                self.env['FAIL_CALL'] = call
                r = self.run_package('--signing-mode', 'adhoc')
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())

    def test_output_created_during_build_is_preserved(self):
        self.env['RACE_OUTPUT'] = str(self.output)
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn('package_status=', r.stdout)
        self.assertEqual(list(self.output.iterdir()), [self.output / 'sentinel'])
        self.assertEqual((self.output / 'sentinel').read_text(), 'preserve')

    def test_developer_signatures_require_authority_and_timestamp(self):
        self.developer()
        for key in ['NO_AUTHORITY', 'NO_TIMESTAMP']:
            with self.subTest(key=key):
                self.env[key] = '1'
                if self.output.exists(): self.output.unlink()
                r = self.run_package('--signing-mode', 'developer-id')
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())
                self.env.pop(key)

    def test_notary_ticket_and_assessment_failures(self):
        self.developer()
        for call in ['xcrun:stapler:staple', 'xcrun:stapler:validate',
                     'spctl:--assess:--type']:
            with self.subTest(call=call):
                self.env['FAIL_CALL'] = call
                r = self.run_package('--signing-mode', 'developer-id', '--notarize', '--notary-profile', 'profile')
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertNotIn('package_status=', r.stdout)

    def test_runtime_flag_required_even_when_verification_succeeds(self):
        self.env['NO_RUNTIME'] = '1'
        r = self.run_package('--signing-mode', 'adhoc')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.output.exists())
        self.assertFalse(any(c[0] == 'pkgbuild' for c in self.calls()))

    def test_zero_exit_notary_invalid_or_in_progress_is_not_success(self):
        self.developer()
        for status in ['Invalid', 'In Progress', '']:
            with self.subTest(status=status):
                self.env['NOTARY_STATUS'] = status
                r = self.run_package('--signing-mode', 'developer-id', '--notarize', '--notary-profile', 'profile')
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertNotIn('package_status=', r.stdout)
        self.assertFalse(any(c[0] == 'xcrun' and 'staple' in c for c in self.calls()))

    def test_arm64_inputs_and_legacy_certificate_path(self):
        new = self.numbat.with_name('numbat_vtest_darwin_arm64')
        self.numbat.rename(new)
        self.numbat = new
        self.binary.write_bytes(b'MACHO_ARM64')
        (self.numbat / 'numbat').write_bytes(b'MACHO_ARM64')
        self.pin()
        r = self.run_package('--signing-mode', 'adhoc', '--arch', 'arm64')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('architecture=arm64', r.stdout)
        self.output.unlink()
        self.log.unlink()
        self.developer()
        r = self.run_package('--arch', 'arm64', legacy=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        signing = [c for c in self.calls() if c[0] == 'codesign' and '--sign' in c]
        self.assertEqual(len(signing), 1)  # Legacy signs only Numbat; workflow owns GitAI.
        self.assertEqual(Path(signing[0][-1]).name, 'numbat')
        self.assertTrue(any(c[0] == 'productsign' for c in self.calls()))

    def test_legacy_unsigned_caller_remains_unsigned(self):
        r = self.run_package(legacy=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any(c[0] in ['codesign', 'productsign', 'xcrun'] for c in self.calls()))


@unittest.skipUnless(platform.system() == 'Darwin' and all(shutil.which(t) for t in ['clang', 'codesign', 'pkgbuild', 'pkgutil', 'lipo']), 'native Apple tools required')
class NativeSigning(PackageFixture, unittest.TestCase):
    def test_native_fixture(self):
        self.env['PATH'] = os.environ['PATH']
        arch = 'arm64' if platform.machine() == 'arm64' else 'x86_64'
        c = self.base / 'tiny.c'
        c.write_text('int main(void) { return 0; }\n')
        subprocess.run(['clang', '-arch', arch, str(c), '-o', str(self.binary)], check=True, capture_output=True)
        shutil.copyfile(self.binary, self.numbat / 'numbat')
        if arch == 'arm64':
            new = self.numbat.with_name('numbat_vtest_darwin_arm64')
            self.numbat.rename(new)
            self.numbat = new
        self.pin()
        before = digest(self.binary)
        numbat_before = digest(self.numbat / 'numbat')
        args = self.args()
        args[args.index('--arch') + 1] = 'arm64' if arch == 'arm64' else 'x64'
        r = subprocess.run(['bash', str(WRAPPER)] + args + ['--signing-mode', 'adhoc'], env=self.env, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(digest(self.binary), before)
        self.assertEqual(digest(self.numbat / 'numbat'), numbat_before)
        self.assertIn('artifact_sha256=' + digest(self.output), r.stdout)
        expanded = self.base / 'expanded'
        subprocess.run(['pkgutil', '--expand', str(self.output), str(expanded)], check=True, capture_output=True)
        import xml.etree.ElementTree as ET
        info = ET.parse(expanded / 'PackageInfo').getroot()
        self.assertEqual(info.attrib['identifier'], 'com.git-ai.git-ai')
        self.assertEqual(info.attrib['version'], '1.6.19')
        bom = subprocess.run(['lsbom', '-s', str(expanded / 'Bom')], capture_output=True, text=True, check=True)
        self.assertEqual(bom.stdout.strip(), '.')
        for name in ['preinstall', 'postinstall']:
            self.assertEqual((expanded / 'Scripts' / name).read_bytes(),
                             (ROOT / 'packaging/macos/scripts' / name).read_bytes())
        self.assertEqual((expanded / 'Scripts/trust/root.json').read_text(), '{}')
        signature = subprocess.run(['pkgutil', '--check-signature', str(self.output)], capture_output=True)
        self.assertNotEqual(signature.returncode, 0)  # Installer stays unsigned.
        for component in ['git-ai', 'numbat']:
            p = expanded / 'Scripts' / component
            subprocess.run(['codesign', '--verify', '--strict', str(p)], check=True, capture_output=True)
            flags = subprocess.run(['codesign', '-d', '--verbose=4', str(p)], capture_output=True, text=True, check=True)
            self.assertRegex(flags.stderr, r'flags=0x[0-9a-f]+\([^)]*runtime[,) ]')
            self.assertIn('Signature=adhoc', flags.stderr)
            self.assertNotIn('Timestamp=', flags.stderr)
            self.assertIn('packaged_' + ('git_ai' if component == 'git-ai' else 'numbat') + '_sha256=' + digest(p), r.stdout)
            with p.open('r+b') as f:
                f.seek(4096)
                f.write(b'BROKEN')
            self.assertNotEqual(subprocess.run(['codesign', '--verify', '--strict', str(p)], capture_output=True).returncode, 0)

if __name__ == '__main__':
    unittest.main(verbosity=2)
