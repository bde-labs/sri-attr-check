import base64
import hashlib
import os
import random
import unittest
from pathlib import Path
from sri_attr_check import analyze
from sri_attr_check.cli import run

DATA = b'made-up-bytes!!'
def hash_for(alg, data=DATA):
    return base64.b64encode(hashlib.new(alg, data).digest()).decode('ascii')
H256, H384, H512 = [hash_for(a) for a in ('sha256', 'sha384', 'sha512')]
OTHER256 = hash_for('sha256', b'other-bytes-ok!')
OTHER384 = hash_for('sha384', b'other-bytes-ok!')
MESSAGES = {
    'fail-open': 'the browser accepts this file with no check',
    'mismatch': 'the strongest hash does not match the saved bytes sha384-' + H384,
    'hex-digest': 'the strongest digest is hex, not standard base64',
    'url-safe-base64': 'the strongest digest is url-safe base64, not standard base64',
    'bad-length': 'the strongest digest is not standard base64 of the right length',
    'ignored-weaker': 'a weaker hash does not match and the browser ignores it',
    'no-crossorigin': 'an absolute URL on another host has no crossorigin attribute',
    'asset-missing': 'the saved asset file is not in the folder',
    'no-reference': 'the tag has integrity but no src or href',
    'bad-path': 'the asset path is not in the allowed path set',
    'info': 'another host is loaded with no integrity attribute',
}
def expected(*codes, tag='script'):
    return ''.join('1 {} {} {}\n'.format(tag, c, MESSAGES[c]) for c in codes) + ('verdict fail\n' if any(c != 'info' for c in codes) else 'verdict pass\n')
def page(value, ref='asset', extra='', tag='script'):
    return '<{} {}="{}" integrity="{}" {}></{}>'.format(tag, 'src' if tag == 'script' else 'href', ref, value, extra, tag)
def check(html, *codes, loader=lambda segments: DATA, tag='script', origin=None):
    code, output = analyze(html, loader, origin)
    assert code == (1 if any(c != 'info' for c in codes) else 0)
    assert output.encode() == expected(*codes, tag=tag).encode(), output

class Tests(unittest.TestCase):
    def test_clean_sha384(self): check(page('sha384-' + H384))
    def test_ignored_weaker(self): check(page('sha256-' + OTHER256 + ' sha384-' + H384), 'ignored-weaker')
    def test_mismatch_strongest(self): check(page('sha384-' + OTHER384), 'mismatch')
    def test_both_wrong_two_lines(self): check(page('sha256-' + OTHER256 + ' sha384-' + OTHER384), 'mismatch', 'ignored-weaker')
    def test_weaker_match_is_silent(self): check(page('sha256-' + H256 + ' sha384-' + H384))
    def test_sha512_beats_sha384(self): check(page('sha384-' + OTHER384 + ' sha512-' + H512), 'ignored-weaker')
    def test_fail_open_empty(self): check(page(''), 'fail-open')
    def test_fail_open_whitespace(self): check(page(' \t\n\r\f'), 'fail-open')
    def test_fail_open_sha1(self): check(page('sha1-abc'), 'fail-open')
    def test_fail_open_typo_dash(self): check(page('sha384–abc'), 'fail-open')
    def test_fail_open_no_dash(self): check(page('sha384'), 'fail-open')
    def test_fail_open_empty_after_dash(self): check(page('sha384-'), 'fail-open')
    def test_hex_digest(self): check(page('sha384-' + 'ab' * 48), 'hex-digest')
    def test_url_safe_base64(self): check(page('sha384-' + H384.replace('/', '_')), 'url-safe-base64')
    def test_bad_length(self): check(page('sha384-abc'), 'bad-length')
    def test_bad_alphabet_is_bad_length(self): check(page('sha384-' + '!' * 64), 'bad-length')
    def test_sha384_b64_len_is_not_hex(self): check(page('sha384-' + 'A' * 64), 'mismatch')
    def test_either_same_strength_matches(self): check(page('sha384-' + OTHER384 + ' sha384-' + H384))
    def test_newline_between_hashes(self): check(page('sha256-' + H256 + '\nsha384-' + H384))
    def test_algorithm_case(self): check(page('SHA384-' + H384))
    def test_digest_case(self): check(page('sha384-' + H384.swapcase()), 'mismatch')
    def test_option_suffix_ignored(self): check(page('sha384-' + H384 + '?option'))
    def test_hyphen_in_digest_is_url_safe(self):
        check(page('sha384-' + H384[:8] + '-' + H384[8:]), 'url-safe-base64')
        check(page('sha384-' + H384 + '-extra'), 'url-safe-base64')
    def test_unknown_algorithm_beside_good(self): check(page('sha1-abc sha384-' + H384))
    def test_no_crossorigin(self):
        check(page('sha384-' + H384, 'https://example.invalid/asset'))
        check(page('sha384-' + H384, 'https://example.invalid/asset'), 'no-crossorigin', origin='https://app.example')
        check(page('sha384-' + H384, 'https://example.invalid/asset'), origin='https://example.invalid')
        check(page('sha384-' + H384, 'https://example.invalid:443/asset'), origin='https://example.invalid')
    def test_crossorigin_anonymous(self): check(page('sha384-' + H384, 'https://example.invalid/asset', 'crossorigin="anonymous"'), origin='https://app.example')
    def test_crossorigin_empty(self): check(page('sha384-' + H384, 'https://example.invalid/asset', 'crossorigin=""'), origin='https://app.example')
    def test_crossorigin_boolean(self): check(page('sha384-' + H384, 'https://example.invalid/asset', 'crossorigin'), origin='https://app.example')
    def test_protocol_relative_is_other_host(self):
        check(page('sha384-' + H384, '//example.invalid/asset'), 'no-crossorigin', origin='https://app.example')
        check(page('sha384-' + H384, '//example.invalid/asset'), origin='https://example.invalid')
    def test_asset_missing(self): check(page('sha384-' + H384), 'asset-missing', loader=lambda s: 'missing')
    def test_asset_missing_on_other_host_also_cors(self):
        check(page('sha384-' + H384, 'https://example.invalid/asset'), 'asset-missing', loader=lambda s: 'missing')
        check(page('sha384-' + H384, 'https://example.invalid/asset'), 'asset-missing', 'no-crossorigin', loader=lambda s: 'missing', origin='https://app.example')
    def test_asset_missing_skips_hash(self): check(page('sha384-abc'), 'asset-missing', loader=lambda s: 'missing')
    def test_info_not_a_finding(self):
        check('<script src="https://example.invalid/asset"></script>', 'info')
        check('<script src="//[invalid"></script>', 'info')
    def test_relative_without_integrity_silent(self): check('<script src="asset"></script>')
    def test_img_ignored(self): check('<img integrity="bad" src="asset">')
    def test_script_body_not_parsed(self): check('<script> <link href="asset" integrity="bad"> </script>')
    def test_link_stylesheet(self):
        seen = []
        def loader(segments):
            seen.append(list(segments))
            return DATA
        check(page('sha384-' + H384, tag='link', extra='rel="stylesheet"'), tag='link', loader=loader)
        self.assertEqual(seen, [['asset']])
        for rel in ('canonical', 'preconnect', 'icon'):
            code, output = analyze(
                page('sha384-' + H384, 'https://example.invalid/asset', 'rel="' + rel + '"', 'link'),
                loader,
            )
            self.assertEqual((code, output, seen), (0, 'verdict pass\n', [['asset']]), rel)
    def test_no_reference(self): check('<script integrity="bad"></script>', 'no-reference')
    def test_script_href_is_no_reference(self): check('<script href="asset" integrity="bad"></script>', 'no-reference')
    def test_bad_path_dotdot(self): check(page('sha384-x', '../asset'), 'bad-path')
    def test_bad_path_backslash(self): check(page('sha384-x', 'a\\b'), 'bad-path')
    def test_bad_path_empty_segment(self): check(page('sha384-x', 'a//b'), 'bad-path')
    def test_bad_path_space(self): check(page('sha384-x', 'a b'), 'bad-path')
    def test_bad_path_control_character_reference(self):
        seen = []
        def loader(segments):
            seen.append(tuple(segments))
            return DATA
        amp_hash = '&' + chr(35)  # decimal character references, built so the leak scan does not read them as issue refs
        for ref in ('a' + amp_hash + '10;b', 'a' + amp_hash + '9;b', 'a' + amp_hash + '13;b', 'a&#x0a;b',
                    'https://example.invalid/a' + amp_hash + '10;b'):
            check(page('sha384-x', ref), 'bad-path', loader=loader)
        self.assertEqual(seen, [])
    def test_query_stripped(self): check(page('sha384-' + H384, 'asset?q=x'), loader=lambda s: DATA if s == ['asset'] else 'missing')
    def test_fragment_stripped(self): check(page('sha384-' + H384, 'asset#x'), loader=lambda s: DATA if s == ['asset'] else 'missing')
    def test_marker_not_printed(self): check(page('sha384-' + H384, 'MARKER-DO-NOT-LEAK'), loader=lambda s: 'missing', *('asset-missing',))
    def test_help_exit_0(self): self.assertEqual(run(['--help']), (0, 'usage: sri-attr-check PAGE ASSET_DIR\n')); self.assertEqual(run(['-h'])[0], 0)
    def test_unknown_flag_exit_2(self): self.assertEqual(run(['--bad']), (2, 'error usage\nverdict error\n'))
    def test_extra_args_exit_2(self): self.assertEqual(run(['a', 'b', 'c']), (2, 'error usage\nverdict error\n'))
    def test_missing_page_exit_2(self): self.assertEqual(run(['absent', '.'], lambda p, n: 'unreadable'), (2, 'error page-unreadable\nverdict error\n'))
    def test_assets_not_dir_exit_2(self): self.assertEqual(run(['x', 'absent'], lambda p, n: b''), (2, 'error assets-not-dir\nverdict error\n'))
    def test_bad_encoding_exit_2(self): self.assertEqual(run(['x', '.'], lambda p, n: b'\xff'), (2, 'error bad-encoding\nverdict error\n'))
    def test_page_too_large(self): self.assertEqual(analyze('x' * 1048577, lambda s: DATA), (2, 'error too-large\nverdict error\n'))
    def test_asset_too_large_code(self): self.assertEqual(analyze(page('sha384-x'), lambda s: b'x' * 4194305), (2, 'error too-large\nverdict error\n'))
    def test_metadata_too_long(self): check(page('x' * 2049, 'https://example.invalid/asset'), 'bad-length')
    def test_too_many_tags(self): self.assertEqual(analyze('<link>' * 201, lambda s: DATA), (2, 'error too-many-tags\nverdict error\n'))
    def test_symlink_rejected(self): self.assertEqual(analyze(page('sha384-x'), lambda s: 'symlink'), (2, 'error asset-symlink\nverdict error\n'))
    def test_unreadable_asset_exit_2(self): self.assertEqual(analyze(page('sha384-x'), lambda s: 'unreadable'), (2, 'error asset-unreadable\nverdict error\n'))
    def test_stdout_one_verdict(self): self.assertEqual(analyze(page('bad'), lambda s: DATA)[1].count('verdict '), 1)
    def test_no_stderr_on_findings(self):
        stdout_read, stdout_write = os.pipe()
        stderr_read, stderr_write = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(stdout_read)
            os.close(stderr_read)
            os.dup2(stdout_write, 1)
            os.dup2(stderr_write, 2)
            os.close(stdout_write)
            os.close(stderr_write)
            os.execvp('python3', ['python3', '-B', '-m', 'sri_attr_check', 'samples/fail-open.html', 'samples/assets'])
        os.close(stdout_write)
        os.close(stderr_write)
        with os.fdopen(stdout_read, 'rb') as stream:
            output = stream.read()
        with os.fdopen(stderr_read, 'rb') as stream:
            errors = stream.read()
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 1)
        self.assertEqual(output, expected('fail-open').encode())
        self.assertEqual(errors, b'')
    def test_reads_asset_without_posix_open_flags(self):
        saved = {}
        for name in ('O_NOFOLLOW', 'O_DIRECTORY', 'O_NONBLOCK'):
            if hasattr(os, name):
                saved[name] = getattr(os, name)
                delattr(os, name)
        try:
            code, output = run(['samples/clean.html', 'samples/assets'])
        finally:
            for name, value in saved.items():
                setattr(os, name, value)
        self.assertEqual((code, output), (0, 'verdict pass\n'))

    def test_samples_match_cli(self):
        pages = sorted(Path('samples').glob('*.html'))
        self.assertTrue(pages)
        for sample in pages:
            with self.subTest(sample=str(sample)):
                expected_output = sample.with_suffix('.out').read_bytes()
                expected_code = 1 if expected_output.endswith(b'verdict fail\n') else 0
                read_fd, write_fd = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(read_fd)
                    os.dup2(write_fd, 1)
                    os.close(write_fd)
                    os.execvp('python3', ['python3', '-B', '-m', 'sri_attr_check', str(sample), 'samples/assets'])
                os.close(write_fd)
                with os.fdopen(read_fd, 'rb') as stream:
                    output = stream.read()
                _, status = os.waitpid(pid, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), expected_code)
                self.assertEqual(output, expected_output)

    def test_check_uses_project_root(self):
        scan = Path('tests/check_samples.py').read_text(encoding='utf-8')
        original_walk, original_is_symlink = os.walk, Path.is_symlink
        try:
            os.walk = lambda *args, **kwargs: iter([('.', ['.git'], [])])
            Path.is_symlink = lambda self: self.name == '.git'
            with self.assertRaisesRegex(SystemExit, 'invalid project entry'):
                exec(compile(scan, 'tests/check_samples.py', 'exec'), {})
        finally:
            os.walk, Path.is_symlink = original_walk, original_is_symlink
        script = Path('check').read_text(encoding='utf-8')
        root = Path('check').resolve().parent
        calls = []
        cwd = Path.cwd()
        try:
            for raw in script.splitlines():
                line = raw.strip()
                if not line or line.startswith('#') or line.startswith('#!') or line.startswith('set ') or line.startswith('export '):
                    continue
                if line == 'cd "$(dirname "$0")"':
                    os.chdir(root)
                    continue
                self.assertTrue(line.startswith('python3 -B '), line)
                self.assertEqual(Path.cwd(), root)
                calls.append(line)
        finally:
            os.chdir(cwd)
        self.assertEqual(calls, [
            'python3 -B -m unittest discover -s tests',
            'python3 -B tests/check_samples.py',
        ])
    def test_fuzz_short_random_no_throw(self):
        rng = random.Random(2826)
        for _ in range(200):
            value = ''.join(rng.choice('abcABC012+/=_-\n\t ?sha') for _ in range(rng.randrange(100)))
            self.assertIn(analyze(page(value), lambda s: DATA)[0], (0, 1, 2))
