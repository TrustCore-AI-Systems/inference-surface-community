import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from trustcore_reverse_community.scanner import scan_text, scan_file, to_json, MAX_BYTES
from trustcore_reverse_community.__main__ import main

class DisclosureScannerTests(unittest.TestCase):
    def test_safe_document_has_no_findings(self):
        r=scan_text('Public architecture overview.\nNo sensitive information.\n')
        self.assertEqual(r['summary']['count'],0)
        self.assertEqual(r['summary']['highest_severity'],'NONE')
        self.assertEqual(r['tool_version'],'0.1.0')

    def test_credential_shape_is_redacted(self):
        marker='ghp_'+'A'*36
        r=scan_text('Value: '+marker+'\n')
        self.assertEqual(r['findings'][0]['id'],'TOKEN_SHAPE')
        self.assertNotIn(marker,to_json(r))

    def test_advertised_credential_markers_are_redacted(self):
        examples = (
            ('password=ExampleLongValue123', 'SECRET_ASSIGNMENT'),
            ('AKIA' + 'A' * 16, 'TOKEN_SHAPE'),
            ('sk-' + 'A' * 24, 'TOKEN_SHAPE'),
        )
        for marker, rule_id in examples:
            with self.subTest(rule_id=rule_id, shape=marker[:4]):
                report = scan_text('Value: ' + marker + '\n')
                self.assertIn(rule_id, [finding['id'] for finding in report['findings']])
                self.assertNotIn(marker, to_json(report))

    def test_home_path_is_redacted(self):
        marker='/home/specialperson/private/repo'
        r=scan_text('Path: '+marker+'\n')
        self.assertIn('USER_HOME_PATH',[x['id'] for x in r['findings']])
        self.assertNotIn(marker,to_json(r))

    def test_windows_home_path_is_redacted(self):
        marker = r'C:\Users\Alice\private\note.txt'
        report = scan_text('Path: ' + marker + '\n')
        self.assertIn('USER_HOME_PATH', [finding['id'] for finding in report['findings']])
        self.assertNotIn(marker, to_json(report))

    def test_home_directory_without_child_path_is_reported(self):
        for marker in ('/home/Alice', r'C:\Users\Alice'):
            with self.subTest(marker=marker):
                report = scan_text('Owner path: ' + marker + '\n')
                self.assertIn('USER_HOME_PATH', [finding['id'] for finding in report['findings']])

    def test_private_key_header(self):
        r=scan_text('-----BEGIN OPENSSH PRIVATE KEY-----\n')
        self.assertEqual(r['summary']['highest_severity'],'HIGH')

    def test_encrypted_private_key_header(self):
        report = scan_text('-----BEGIN ENCRYPTED PRIVATE KEY-----\n')
        self.assertIn('PRIVATE_KEY_HEADER', [finding['id'] for finding in report['findings']])

    def test_private_address(self):
        r=scan_text('172.21.34.5 internal\n')
        self.assertEqual(r['findings'][0]['id'],'PRIVATE_IPV4')

    def test_private_ipv4_rejects_impossible_octets(self):
        report = scan_text('Bad examples: 192.168.999.999 and 10.256.1.2\n')
        self.assertNotIn('PRIVATE_IPV4', [finding['id'] for finding in report['findings']])
        valid = scan_text('Real private address: 192.168.255.255\n')
        self.assertIn('PRIVATE_IPV4', [finding['id'] for finding in valid['findings']])

    def test_private_ipv4_range_edges(self):
        for address in ('10.0.0.0', '10.255.255.255', '172.16.0.0', '172.31.255.255'):
            with self.subTest(address=address):
                report = scan_text('Address: ' + address)
                self.assertIn('PRIVATE_IPV4', [finding['id'] for finding in report['findings']])
        for address in ('172.15.255.255', '172.32.0.0', '192.169.0.1'):
            with self.subTest(address=address):
                report = scan_text('Address: ' + address)
                self.assertNotIn('PRIVATE_IPV4', [finding['id'] for finding in report['findings']])

    def test_private_ipv4_sentence_period_without_partial_address(self):
        sentence = scan_text('The address is 10.0.0.1.\n')
        self.assertIn('PRIVATE_IPV4', [finding['id'] for finding in sentence['findings']])
        for malformed in ('10.0.0.1.2', '10.0.0.1.extra'):
            with self.subTest(malformed=malformed):
                report = scan_text('Malformed address: ' + malformed)
                self.assertNotIn('PRIVATE_IPV4', [finding['id'] for finding in report['findings']])

    def test_hidden_html_comment_is_reported_without_its_contents(self):
        marker = 'Internal launch note for reviewers'
        report = scan_text('Public heading\n<!-- ' + marker + ' -->\n')
        self.assertIn('SOURCE_COMMENT', [finding['id'] for finding in report['findings']])
        self.assertEqual(report['findings'][0]['line'], 2)
        self.assertNotIn(marker, to_json(report))

    def test_output_is_deterministic(self):
        t='192.168.0.1\nfoo\n'
        self.assertEqual(scan_text(t),scan_text(t))
        self.assertIn('HUMAN REVIEW REQUIRED',to_json(scan_text(t)))

    def test_filename_discloses_no_parent_path(self):
        r=scan_text('fine',document_name='/tmp/fictitious/path/file.md')
        self.assertEqual(r['document'],'file.md')
        self.assertNotIn('/tmp/',to_json(r))

    def test_windows_document_name_discloses_no_parent_path(self):
        report = scan_text('fine', document_name=r'C:\Users\Alice\private\file.md')
        self.assertEqual(report['document'], 'file.md')
        self.assertNotIn('Alice', to_json(report))

    def test_inputs_are_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'doc.md';p.write_bytes(b'X'*(MAX_BYTES+1))
            with self.assertRaisesRegex(ValueError,'exceeds'):scan_file(p)

    def test_exact_size_limit_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'limit.md'
            source.write_bytes(b'A' * MAX_BYTES)
            self.assertEqual(scan_file(source)['document_bytes'], MAX_BYTES)

    def test_rejects_nontext(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'evil.py';p.write_text('no')
            with self.assertRaises(ValueError):scan_file(p)

    def test_rejects_nul_containing_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'binary.md'
            source.write_bytes(b'public\x00private\n')
            with self.assertRaisesRegex(ValueError, 'NUL'):
                scan_file(source)

    def test_rejects_symlink_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'source.md'
            target.write_text('Internal note\n')
            link = Path(tmp) / 'link.md'
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest('symlinks unavailable')
            with self.assertRaises(ValueError):
                scan_file(link)

    def test_cli_stdout_no_side_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'doc.md';p.write_text('Hello\n')
            import sys
            saved=sys.argv;sys.argv=['reverse',str(p)]
            try:
                output=io.StringIO()
                with redirect_stdout(output):rc=main()
            finally:sys.argv=saved
            self.assertEqual(rc,0)
            self.assertEqual(json.loads(output.getvalue())['summary']['count'],0)
            self.assertEqual(len(list(Path(tmp).iterdir())),1)

    def test_explicit_output_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'doc.md';p.write_text('Hello\n');out=Path(tmp)/'out.json';out.write_text('original')
            import sys
            saved=sys.argv;sys.argv=['reverse',str(p),'--output',str(out)]
            try:
                with redirect_stderr(io.StringIO()):
                    rc=main()
            finally:sys.argv=saved
            self.assertEqual(rc,1)
            self.assertEqual(out.read_text(),'original')

    def test_output_report_is_private(self):
        if os.name != 'posix':
            self.skipTest('POSIX file permissions')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'doc.md'
            p.write_text('192.168.1.7\n')
            out = Path(tmp) / 'review.json'
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(p), '--output', str(out)]
            try:
                with redirect_stdout(io.StringIO()):
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 0)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_fail_on_findings_blocks_low_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'doc.md'
            p.write_text('192.168.1.7\n')
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(p), '--fail-on-findings']
            try:
                with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(output.getvalue())['summary']['highest_severity'], 'LOW')

    def test_text_report_guides_review_without_echoing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'doc.md'
            marker = '192.168.1.7'
            p.write_text('Address: ' + marker + '\n')
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(p), '--format', 'text', '--fail-on-findings']
            try:
                with redirect_stdout(io.StringIO()) as output:
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 2)
            self.assertIn('PRIVATE_IPV4', output.getvalue())
            self.assertIn('line 1', output.getvalue())
            self.assertIn('review required', output.getvalue().lower())
            self.assertIn('0.1.0', output.getvalue())
            self.assertNotIn(marker, output.getvalue())

    def test_text_report_with_no_findings_still_requires_human_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'doc.md'
            p.write_text('Public overview.\n')
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(p), '--format', 'text', '--fail-on-findings']
            try:
                with redirect_stdout(io.StringIO()) as output:
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 0)
            self.assertIn('no markers detected', output.getvalue().lower())
            self.assertIn('HUMAN REVIEW REQUIRED', output.getvalue())

    def test_cli_usage_error_is_not_review_gate(self):
        import sys
        saved = sys.argv
        sys.argv = ['/usr/local/bin/private-customer-name', 'draft.md', '--private-customer-name']
        try:
            with redirect_stderr(io.StringIO()) as errors:
                with self.assertRaises(SystemExit) as raised:
                    main()
        finally:
            sys.argv = saved
        self.assertEqual(raised.exception.code, 1)
        self.assertNotIn('private-customer-name', errors.getvalue())

    def test_output_confirmation_does_not_echo_private_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'draft.md'
            source.write_text('Public text\n', encoding='utf-8')
            destination = Path(tmp) / 'private-customer-name' / 'report.json'
            destination.parent.mkdir()
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(source), '--output', str(destination)]
            try:
                with redirect_stdout(io.StringIO()) as output:
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 0)
            self.assertTrue(destination.is_file())
            self.assertNotIn('private-customer-name', output.getvalue())

    def test_missing_input_error_does_not_echo_private_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / 'private-customer-name' / 'draft.md'
            import sys
            saved = sys.argv
            sys.argv = ['reverse', str(missing)]
            try:
                with redirect_stderr(io.StringIO()) as errors:
                    rc = main()
            finally:
                sys.argv = saved
            self.assertEqual(rc, 1)
            self.assertNotIn('private-customer-name', errors.getvalue())
            self.assertIn('Review failed', errors.getvalue())

    def test_cli_reports_version_without_document(self):
        import sys
        saved = sys.argv
        sys.argv = ['reverse', '--version']
        try:
            with redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as raised:
                    main()
        finally:
            sys.argv = saved
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), '0.1.0')

if __name__ == '__main__': unittest.main()
