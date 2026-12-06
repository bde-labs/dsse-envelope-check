from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional
from .codec import decode_dsse_base64, load_json
from .ecdsa_p256 import on_curve, parse_signature, verify_p256_signature
from .pae import compute_pae, lint_payload_type


def load_keyset(path: str) -> List[Dict[str, Any]]:
    obj = load_json(path)
    if set(obj) != {'keys'} or not isinstance(obj['keys'], list) or not obj['keys']:
        raise ValueError('invalid keyset')
    keys, names, points = [], set(), set()
    for item in obj['keys']:
        if not isinstance(item, dict) or set(item) - {'name', 'algorithm', 'keyid', 'x', 'y', 'public_key'}:
            raise ValueError('invalid key object')
        name, algorithm, keyid = item.get('name'), item.get('algorithm'), item.get('keyid', '')
        if not isinstance(name, str) or not name.strip() or name in names or not isinstance(algorithm, str) or not algorithm.strip() or not isinstance(keyid, str):
            raise ValueError('invalid key metadata')
        names.add(name)
        key = {'name': name, 'algorithm': algorithm, 'keyid': keyid}
        if algorithm == 'ecdsa-p256-sha256':
            def coordinate(value):
                if isinstance(value, bool):
                    raise ValueError('invalid coordinate')
                if isinstance(value, int):
                    return value
                if isinstance(value, str) and re.fullmatch(r'[0-9]+', value):
                    return int(value, 10)
                if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,64}', value):
                    return int(value, 16)
                raise ValueError('invalid coordinate')
            point = coordinate(item.get('x')), coordinate(item.get('y'))
            if not on_curve(point) or point in points:
                raise ValueError('invalid or duplicate point')
            points.add(point)
            key['point'] = point
        keys.append(key)
    return keys


def check_envelope(envelope: Dict[str, Any], keys: Optional[List[Dict[str, Any]]] = None,
                   threshold: int = 1, expected_payload_type: Optional[str] = None,
                   payload_file_bytes: Optional[bytes] = None, strict: bool = False) -> Dict[str, Any]:
    findings = []
    def finding(severity, code, **details):
        findings.append(dict(severity=severity, code=code, **details))
    def error(code, **details):
        finding('error', code, **details)
    for key in keys or []:
        if key['algorithm'] != 'ecdsa-p256-sha256':
            finding('warning', 'keyset_unsupported_algorithm', name=key['name'], algorithm=key['algorithm'])
    payload, typ = None, None
    payload_info = None
    if 'payload' not in envelope:
        error('envelope_missing_payload')
    elif not isinstance(envelope['payload'], str):
        error('envelope_invalid_field_type', field='payload')
    else:
        try:
            encoding, payload = decode_dsse_base64(envelope['payload'])
            payload_info = {'encoding': encoding, 'bytes': len(payload)}
        except ValueError:
            error('envelope_invalid_payload_base64')
    type_info = None
    if 'payloadType' not in envelope:
        error('envelope_missing_payload_type')
    elif not isinstance(envelope['payloadType'], str):
        error('envelope_invalid_field_type', field='payloadType')
    else:
        typ = envelope['payloadType']
        kind, warnings = lint_payload_type(typ)
        findings.extend(warnings)
        type_info = {'value': typ, 'kind': kind}
        if expected_payload_type is not None and typ != expected_payload_type:
            error('payload_type_mismatch', expected=expected_payload_type, actual=typ)
    signatures = []
    if 'signatures' not in envelope:
        error('envelope_missing_signatures')
    elif not isinstance(envelope['signatures'], list):
        error('envelope_invalid_field_type', field='signatures')
    else:
        if not envelope['signatures']:
            error('envelope_empty_signatures')
        for index, entry in enumerate(envelope['signatures']):
            if not isinstance(entry, dict):
                error('signature_invalid_entry', index=index)
                continue
            valid = True
            keyid = entry.get('keyid', '')
            if not isinstance(keyid, str):
                error('signature_invalid_field_type', index=index, field='keyid')
                valid = False
            if 'sig' not in entry:
                error('signature_missing_sig', index=index)
                continue
            if not isinstance(entry['sig'], str):
                error('signature_invalid_field_type', index=index, field='sig')
                continue
            try:
                encoding, sig = decode_dsse_base64(entry['sig'])
            except ValueError:
                error('signature_invalid_sig_base64', index=index)
                continue
            if valid:
                signatures.append((index, keyid, encoding, sig))
    pae_info = None
    pae = None
    if typ is not None and payload is not None:
        pae = compute_pae(typ, payload)
        pae_info = {'length': len(pae), 'sha256': hashlib.sha256(pae).hexdigest(), 'payload_type_chars': len(typ), 'payload_type_utf8_bytes': len(typ.encode('utf-8')), 'payload_bytes': len(payload), 'non_ascii_len_divergence': len(typ) != len(typ.encode('utf-8'))}
        if payload_file_bytes is not None and payload != payload_file_bytes:
            error('payload_bytes_mismatch', payload_sha256=hashlib.sha256(payload).hexdigest(), expected_sha256=hashlib.sha256(payload_file_bytes).hexdigest(), payload_bytes=len(payload), expected_bytes=len(payload_file_bytes))
    verification = {'status': 'skipped', 'accepted_keys': [], 'signatures': []}
    if keys is not None and pae is not None:
        accepted = verification['accepted_keys']
        for index, keyid, encoding, sig in signatures:
            fmt, _ = parse_signature(sig)
            result = {'index': index, 'keyid': keyid, 'encoding': encoding, 'format': fmt, 'verified': False}
            for key in keys:
                if key['algorithm'] != 'ecdsa-p256-sha256' or (keyid and key['keyid'] and keyid != key['keyid']):
                    continue
                if verify_p256_signature(pae, sig, key['point']):
                    result['verified'] = True
                    if key['name'] in accepted:
                        finding('warning', 'signature_duplicate_signer', index=index, key_name=key['name'])
                    else:
                        accepted.append(key['name'])
            verification['signatures'].append(result)
        verification['status'] = 'verified' if len(accepted) >= threshold else 'failed'
        if verification['status'] == 'failed':
            error('quorum_not_met', threshold=threshold, accepted=len(accepted))
    has_errors = any(f['severity'] == 'error' for f in findings)
    has_warnings = any(f['severity'] == 'warning' for f in findings)
    verdict = 'fail' if has_errors or (strict and has_warnings) else 'warn' if has_warnings else 'pass'
    return {'verdict': verdict, 'pae': pae_info, 'payload': payload_info, 'payload_type': type_info, 'verification': verification, 'findings': findings}
