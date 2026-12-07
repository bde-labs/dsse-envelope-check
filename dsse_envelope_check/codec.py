from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, Tuple


def load_json(path: str) -> Dict[str, Any]:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result

    def constant(value):
        raise ValueError('invalid JSON constant')

    def validate(value):
        if isinstance(value, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
                raise ValueError('surrogate in JSON string')
        elif isinstance(value, dict):
            for key, item in value.items():
                validate(key)
                validate(item)
        elif isinstance(value, list):
            for item in value:
                validate(item)

    with open(path, encoding='utf-8', errors='strict') as source:
        result = json.load(source, object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(result, dict):
        raise ValueError('JSON root must be an object')
    validate(result)
    return result


def decode_dsse_base64(value: str) -> Tuple[str, bytes]:
    if value == '':
        return 'empty', b''
    url = '-' in value or '_' in value
    pattern = r'[A-Za-z0-9\-_]+={0,2}' if url else r'[A-Za-z0-9+/]+={0,2}'
    if len(value) % 4 or not re.fullmatch(pattern, value):
        raise ValueError('invalid base64')
    try:
        data = base64.b64decode(value, altchars=b'-_' if url else None, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError('invalid base64') from exc
    encoded = (base64.urlsafe_b64encode(data) if url else base64.standard_b64encode(data)).decode('ascii')
    if encoded != value:
        raise ValueError('noncanonical base64')
    return ('urlsafe' if url else 'standard'), data
