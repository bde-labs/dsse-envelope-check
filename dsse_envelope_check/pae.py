from __future__ import annotations

import re


def compute_pae(payload_type: str, payload: bytes) -> bytes:
    typ = payload_type.encode('utf-8')
    return b'DSSEv1 ' + str(len(typ)).encode('ascii') + b' ' + typ + b' ' + str(len(payload)).encode('ascii') + b' ' + payload


def lint_payload_type(value):
    findings = []
    def warn(code, **details):
        findings.append(dict(severity='warning', code=code, **details))
    size = len(value.encode('utf-8'))
    if size != len(value):
        warn('payload_type_non_ascii_len_divergence', char_len=len(value), utf8_byte_len=size)
    uri = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.\-]*):(.*)', value, re.DOTALL)
    mime = re.fullmatch(r"([A-Za-z0-9!#$%&'*+.^_`|~-]+)/([A-Za-z0-9!#$%&'*+.^_`|~-]+)(?:;[\x20-\x7e]*)?", value)
    if not value:
        kind = 'empty'
        warn('payload_type_empty')
    elif uri:
        kind = 'uri'
        scheme, rest = uri.groups()
        invalid = not re.fullmatch(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", value) or re.search(r'%(?![0-9A-Fa-f]{2})', value)
        host = ''
        if rest.startswith('//'):
            authority = re.split(r'[/\?#]', rest[2:], maxsplit=1)[0].rsplit('@', 1)[-1]
            if authority.startswith('['):
                match = re.fullmatch(r'\[([0-9A-Fa-f:.]+)\](?::([0-9]+))?', authority)
                if not match:
                    invalid = True
                else:
                    host = match.group(1)
                    try:
                        import ipaddress
                        ipaddress.IPv6Address(host)
                    except ValueError:
                        invalid = True
            else:
                match = re.fullmatch(r'([^\[\]:]*)(?::([0-9]+))?', authority)
                if not match:
                    invalid = True
                else:
                    host = match.group(1)
        if invalid:
            warn('payload_type_invalid_uri')
        elif scheme != scheme.lower() or re.search(r'[A-Z]', host) or any(re.search(r'[a-f]', m.group()[1:]) for m in re.finditer(r'%[0-9A-Fa-f]{2}', value)):
            warn('payload_type_uri_not_case_normalized')
    elif mime:
        kind = 'media-type'
        if re.search(r'[A-Z]', value):
            warn('payload_type_mime_not_lowercase')
        if (mime.group(1) + '/' + mime.group(2)).lower() in {'application/json', 'text/plain', 'application/octet-stream'}:
            warn('payload_type_generic_media_type')
    else:
        kind = 'unrecognized'
        warn('payload_type_unrecognized_format')
    return kind, findings
