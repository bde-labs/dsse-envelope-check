from __future__ import annotations

import json


def format_json(report):
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True)


def format_text(report):
    lines = ['Verdict: ' + report['verdict'], 'Verification: ' + report['verification']['status']]
    if report['pae']:
        lines.append('PAE SHA-256: ' + report['pae']['sha256'])
    for finding in report['findings']:
        lines.append(finding['severity'] + ': ' + finding['code'])
    return '\n'.join(lines)
