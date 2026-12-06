from __future__ import annotations

import base64
import contextlib
import copy
import io
import json
import unittest
from unittest.mock import mock_open, patch

from dsse_envelope_check import cli
from dsse_envelope_check.codec import decode_dsse_base64, load_json
from dsse_envelope_check.ecdsa_p256 import n, parse_signature, verify_p256_signature
from dsse_envelope_check.pae import compute_pae, lint_payload_type
from dsse_envelope_check.verifier import check_envelope, load_keyset

OFFICIAL = 'samples/official-vector-envelope.json'
OFFKEYS = 'samples/official-vector-keys.json'
MULTI = 'samples/multisig-2of2-envelope.json'
KEYS = 'samples/multisig-keys.json'


def codes(report):
    return [item['code'] for item in report['findings']]


def cli_run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = cli.main(args)
    return result, out.getvalue(), err.getvalue()


def mock_json(value):
    return patch('builtins.open', mock_open(read_data=value))


class TestDSSE(unittest.TestCase):
    def setUp(self):
        self.official = load_json(OFFICIAL)
        self.multi = load_json(MULTI)
        self.keys = load_keyset(KEYS)
        self.offkeys = load_keyset(OFFKEYS)

    def test_official_dsse_v102_test_vector_passes_end_to_end(self):
        status, out, _ = cli_run([OFFICIAL, '--keys', OFFKEYS, '--expected-payload-type', 'http://example.com/HelloWorld', '--payload-file', 'samples/official-vector-payload.txt', '--json'])
        r = json.loads(out)
        self.assertEqual((status, r['verdict'], r['pae']['length'], r['pae']['sha256'], r['verification']['accepted_keys']), (0, 'pass', 54, '217751fac2c4f14edb2c9297fbc34abcb016ba88e74757e875ec4ac16fb6b6a1', ['official-vector']))

    def test_multisig_2of2_urlsafe_raw_and_der_passes(self):
        r = check_envelope(self.multi, self.keys, 2)
        self.assertEqual((r['verdict'], r['payload']['encoding'], r['payload']['bytes'], r['pae']['length'], r['pae']['sha256']), ('pass', 'urlsafe', 47, 97, '4e56a4e8b3948877d4d9eb5541a6d037df690be6a44668c4477730d7a8cc8577'))
        self.assertEqual(r['verification']['accepted_keys'], ['alpha', 'beta'])
        self.assertEqual([s['format'] for s in r['verification']['signatures']], ['raw-p1363', 'asn1-der'])

    def test_duplicate_signer_rejected_for_threshold_2(self):
        r = check_envelope(load_json('samples/failing-dup-signer-envelope.json'), self.keys, 2)
        self.assertEqual(r['verdict'], 'fail')
        self.assertEqual(r['verification']['accepted_keys'], ['alpha'])
        self.assertIn('signature_duplicate_signer', codes(r)); self.assertIn('quorum_not_met', codes(r))
        self.assertEqual(cli_run(['samples/failing-dup-signer-envelope.json', '--keys', KEYS, '--threshold', '2'])[0], 1)

    def test_duplicate_json_keys_rejected_exit_2(self):
        for data in ['{"x":1,"x":2}', '{"signatures":[{"sig":"","sig":""}]}']:
            with mock_json(data):
                self.assertEqual(cli_run(['anything'])[0], 2)

    def test_non_object_json_root_and_nan_and_lone_surrogate_rejected_exit_2(self):
        for data in ['[]', '{"x":NaN}', '{"x":"\\ud800"}']:
            with mock_json(data):
                self.assertEqual(cli_run(['anything'])[0], 2)

    def test_missing_required_envelope_fields_emit_errors(self):
        for field, code in [('payload', 'envelope_missing_payload'), ('payloadType', 'envelope_missing_payload_type'), ('signatures', 'envelope_missing_signatures')]:
            e = copy.deepcopy(self.official); del e[field]
            self.assertIn(code, codes(check_envelope(e)))
        e = copy.deepcopy(self.official); del e['signatures'][0]['sig']
        self.assertIn('signature_missing_sig', codes(check_envelope(e)))

    def test_wrong_envelope_field_types_and_non_string_keyid_emit_errors(self):
        for field in ['payload', 'payloadType', 'signatures']:
            e = copy.deepcopy(self.official); e[field] = 1
            self.assertIn('envelope_invalid_field_type', codes(check_envelope(e)))
        for field, value in [('sig', 1), ('keyid', None), ('keyid', 123)]:
            e = copy.deepcopy(self.official); e['signatures'][0][field] = value
            self.assertIn('signature_invalid_field_type', codes(check_envelope(e)))
        e = copy.deepcopy(self.official); e['signatures'] = [1]
        self.assertIn('signature_invalid_entry', codes(check_envelope(e)))

    def test_empty_signatures_list_fails_while_empty_payload_and_empty_sig_parse(self):
        e = copy.deepcopy(self.official); e['signatures'] = []
        self.assertIn('envelope_empty_signatures', codes(check_envelope(e)))
        with mock_json(json.dumps(e)):
            self.assertEqual(cli_run(['x'])[0], 1)
        e['payload'] = ''; e['signatures'] = [{'sig': ''}]
        self.assertEqual(check_envelope(e)['verdict'], 'pass')
        self.assertFalse(check_envelope(e, self.offkeys)['verification']['signatures'][0]['verified'])

    def test_base64_standard_and_urlsafe_accepted_and_mixed_unpadded_noncanonical_rejected(self):
        for s in ['', 'aGVsbG8=', '+/8=', '-_8=']:
            decode_dsse_base64(s)
        for s in ['+-8=', 'YQ', 'YQ==\n', 'YR==', 'Y Q=']:
            with self.assertRaises(ValueError): decode_dsse_base64(s)
        e = copy.deepcopy(self.official); e['signatures'][0]['sig'] = 'bad'
        self.assertIn('signature_invalid_sig_base64', codes(check_envelope(e)))
        with mock_json(json.dumps(e)):
            self.assertEqual(cli_run(['x'])[0], 1)

    def test_payload_type_generic_and_uppercase_mime_warnings(self):
        for s in ['application/json', 'text/plain', 'application/octet-stream', 'Application/JSON']:
            self.assertIn('payload_type_generic_media_type', [f['code'] for f in lint_payload_type(s)[1]])
        for s in ['Application/JSON', 'text/plain;charset=UTF-8']:
            self.assertIn('payload_type_mime_not_lowercase', [f['code'] for f in lint_payload_type(s)[1]])
        self.assertEqual(lint_payload_type('application/vnd.in-toto+json')[1], [])

    def test_payload_type_uri_case_normalization_and_invalid_uri(self):
        for s in ['HTTPS://example.com/x', 'https://Example.com/x', 'https://[2001:DB8::1]/', 'https://example.com/%2f']:
            self.assertIn('payload_type_uri_not_case_normalized', [f['code'] for f in lint_payload_type(s)[1]])
        self.assertEqual(lint_payload_type('https://UserName' + '@' + 'example.com/Hello%2FWorld')[1], [])
        for s in ['https://example.com/%2', 'https://example.com/\n', 'https://[::1]:no/']:
            self.assertIn('payload_type_invalid_uri', [f['code'] for f in lint_payload_type(s)[1]])

    def test_payload_type_empty_and_unrecognized_format_warnings(self):
        for s, code in [('', 'payload_type_empty'), ('plain-name', 'payload_type_unrecognized_format'), ('application/vnd.in-toto+json\n', 'payload_type_unrecognized_format')]:
            self.assertIn(code, [f['code'] for f in lint_payload_type(s)[1]])

    def test_non_ascii_payload_type_pae_utf8_length_and_verification(self):
        e = {'payloadType': 'https://example.com/café', 'payload': 'aGVsbG8=', 'signatures': [{'sig': 'UJ4bqiAEClnTkkGCh+1s5fIuqUWqTmwa6EebwQimkcKye8ABMRYFTQR32EeK4FL4R+m96Si+2W1L2yZo7vdeNg=='}]}
        r = check_envelope(e, self.keys)
        self.assertEqual((r['pae']['length'], r['pae']['sha256'], r['pae']['payload_type_chars'], r['pae']['payload_type_utf8_bytes']), (43, '1e9c68abe7a262c298f0d53f7a42a4da47a0508e5c12fc7d82b3a2a2c0a2c801', 24, 25))
        self.assertEqual(r['verification']['status'], 'verified')
        self.assertEqual(codes(r), ['payload_type_non_ascii_len_divergence', 'payload_type_invalid_uri'])

    def test_expected_payload_type_exact_match_and_mismatch(self):
        self.assertEqual(check_envelope(self.official, expected_payload_type=self.official['payloadType'])['verdict'], 'pass')
        report = check_envelope(self.official, expected_payload_type=self.official['payloadType'].lower())
        self.assertIn('payload_type_mismatch', codes(report))
        self.assertEqual(report['verdict'], 'fail')

    def test_payload_file_exact_byte_identity_and_reparse_trap(self):
        e = copy.deepcopy(self.official); e['payload'] = base64.b64encode(b'{"x":1}').decode()
        self.assertEqual(check_envelope(e, payload_file_bytes=b'{"x":1}')['verdict'], 'pass')
        self.assertIn('payload_bytes_mismatch', codes(check_envelope(e, payload_file_bytes=b'{ "x": 1 }')))

    def test_strict_mode_promotes_warnings_to_fail_exit_1(self):
        e = copy.deepcopy(self.official); e['payloadType'] = 'application/json'
        self.assertEqual(check_envelope(e)['verdict'], 'warn')
        self.assertEqual(check_envelope(e, strict=True)['verdict'], 'fail')
        with mock_json(json.dumps(e)):
            self.assertEqual(cli_run(['x'])[0], 0)
            self.assertEqual(cli_run(['x', '--strict'])[0], 1)

    def test_keyid_omitted_vs_empty_string_equivalence(self):
        for keyid in [None, '']:
            e = copy.deepcopy(self.official)
            if keyid is not None: e['signatures'][0]['keyid'] = keyid
            self.assertEqual(check_envelope(e, self.offkeys)['verification']['status'], 'verified')

    def test_keyid_never_trusted_without_cryptographic_verification(self):
        e = copy.deepcopy(self.official); e['signatures'][0] = {'keyid': '66301bbf', 'sig': 'YWJj'}
        self.assertIn('quorum_not_met', codes(check_envelope(e, self.offkeys)))
        with patch('dsse_envelope_check.cli.load_json', return_value=e):
            self.assertEqual(cli_run(['x', '--keys', OFFKEYS])[0], 1)

    def test_keyid_mismatch_hint_narrows_candidates(self):
        e = copy.deepcopy(self.multi); e['signatures'] = [e['signatures'][0]]; e['signatures'][0]['keyid'] = 'beta-key-02'
        self.assertIn('quorum_not_met', codes(check_envelope(e, self.keys)))

    def test_mixed_valid_and_unverified_cosignature_still_meets_quorum(self):
        e = copy.deepcopy(self.multi); e['signatures'] = [e['signatures'][0], {'sig': 'YWJj'}]
        self.assertEqual(check_envelope(e, self.keys)['verdict'], 'pass')

    def test_der_strict_parser_rejects_malformed_encodings(self):
        for sig in [bytes.fromhex(s) for s in ['300602010102010100', '3006020180020101', '300702020001020101', '3080020101020101', '3106020101020101', '3006020100020101']]:
            self.assertEqual(parse_signature(sig)[0], 'invalid')
        raw = b'\x00'*31 + b'\x01' + n.to_bytes(32, 'big')
        self.assertEqual(parse_signature(raw)[0], 'invalid')
        der = b'\x30\x26\x02\x01\x01\x02\x21\x00' + n.to_bytes(32, 'big')
        self.assertEqual(parse_signature(der)[0], 'invalid')

    def test_ecdsa_p256_high_s_and_invalid_curve_point_handling(self):
        sig = base64.b64decode(self.official['signatures'][0]['sig']); r, s = int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')
        sig2 = r.to_bytes(32, 'big') + (n-s).to_bytes(32, 'big')
        pae = compute_pae(self.official['payloadType'], b'hello world')
        self.assertTrue(verify_p256_signature(pae, sig2, self.offkeys[0]['point']))
        self.assertFalse(verify_p256_signature(pae, sig2, (1, 1)))
        with mock_json('{"keys":[{"name":"bad","algorithm":"ecdsa-p256-sha256","x":1,"y":1}]}'):
            with self.assertRaises(ValueError): load_keyset('x')

    def test_keyset_unsupported_algorithm_warns_and_skips(self):
        unsupported = {'name': 'other', 'algorithm': 'ed25519', 'keyid': ''}
        r = check_envelope(self.multi, [unsupported] + self.keys)
        self.assertIn('keyset_unsupported_algorithm', codes(r)); self.assertEqual(r['verification']['status'], 'verified')
        self.assertIn('quorum_not_met', codes(check_envelope(self.multi, [unsupported])))
        with patch('dsse_envelope_check.cli.load_keyset', return_value=[unsupported]):
            self.assertEqual(cli_run([MULTI, '--keys', 'x'])[0], 1)

    def test_keyset_rejects_private_key_d_and_bool_and_off_curve_and_dup_points(self):
        obj = load_json(OFFKEYS)
        variants = []
        for field, value in [('d', '1'), ('x', True), ('x', 1)]:
            v = copy.deepcopy(obj); v['keys'][0][field] = value; variants.append(v)
        v = copy.deepcopy(obj); v['keys'].append(copy.deepcopy(v['keys'][0])); variants.append(v)
        v = copy.deepcopy(v); v['keys'][1]['name'] = 'second'; variants.append(v)
        v = copy.deepcopy(obj); v['extra'] = 1; variants.append(v)
        for v in variants:
            with mock_json(json.dumps(v)):
                with self.assertRaises(ValueError): load_keyset('x')
                with patch('dsse_envelope_check.cli.load_json', return_value=self.official):
                    self.assertEqual(cli_run(['x', '--keys', 'x'])[0], 2)

    def test_keyset_hex_and_int_coordinates_accepted(self):
        obj = load_json(OFFKEYS)
        for conv in [int, lambda x: hex(int(x))]:
            v = copy.deepcopy(obj)
            for field in ['x', 'y']: v['keys'][0][field] = conv(v['keys'][0][field])
            with mock_json(json.dumps(v)): keys = load_keyset('x')
            self.assertEqual(check_envelope(self.official, keys)['verification']['status'], 'verified')

    def test_invalid_payload_base64_skips_pae_and_verification_cleanly(self):
        e = copy.deepcopy(self.official); e['payload'] = 'bad'
        with patch('dsse_envelope_check.cli.load_json', return_value=e):
            status, out, _ = cli_run([OFFICIAL, '--keys', OFFKEYS, '--payload-file', 'samples/official-vector-payload.txt', '--json'])
        self.assertEqual(status, 1)
        r = json.loads(out)
        self.assertIsNone(r['pae']); self.assertEqual(r['verification']['status'], 'skipped'); self.assertIn('envelope_invalid_payload_base64', codes(r))

    def test_cli_missing_envelope_argument_exits_2(self):
        status, _, err = cli_run([])
        self.assertEqual(status, 2)
        self.assertIn('usage:', err)
        self.assertIn('envelope', err)

    def test_cli_unknown_flag_exits_2(self):
        self.assertEqual(cli_run([OFFICIAL, '--bogus'])[0], 2)

    def test_cli_threshold_without_keys_and_invalid_threshold_exit_2(self):
        for args in [[OFFICIAL, '--threshold', '1'], [OFFICIAL, '--keys', OFFKEYS, '--threshold', '0'], [OFFICIAL, '--keys', OFFKEYS, '--threshold', 'abc']]:
            self.assertEqual(cli_run(args)[0], 2)

    def test_cli_missing_files_exit_2(self):
        for args in [['missing'], [OFFICIAL, '--keys', 'missing'], [OFFICIAL, '--payload-file', 'missing'],
                     [OFFICIAL, '--keys', ''], [OFFICIAL, '--keys', '', '--threshold', '1'],
                     [OFFICIAL, '--payload-file', '']]:
            self.assertEqual(cli_run(args)[0], 2)

    def test_cli_json_and_text_output_formats(self):
        status, out, _ = cli_run([OFFICIAL, '--json']); self.assertEqual(status, 0)
        self.assertTrue({'verdict', 'pae', 'payload', 'payload_type', 'verification', 'findings'} <= set(json.loads(out)))
        self.assertIn('Verdict: pass', cli_run([OFFICIAL])[1])

    def test_cli_no_keys_structural_mode_exits_0_and_skips_verification(self):
        status, out, _ = cli_run([OFFICIAL, '--json']); r = json.loads(out)
        self.assertEqual((status, r['verdict'], r['verification']['status']), (0, 'pass', 'skipped'))
