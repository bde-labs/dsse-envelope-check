from __future__ import annotations

import argparse
import sys
from .codec import load_json
from .report import format_json, format_text
from .verifier import check_envelope, load_keyset


def main(argv=None):
    parser = argparse.ArgumentParser(description='Validate a DSSE envelope offline.')
    parser.add_argument('envelope')
    parser.add_argument('--keys')
    parser.add_argument('--threshold', type=int)
    parser.add_argument('--expected-payload-type')
    parser.add_argument('--payload-file')
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--json', action='store_true')
    try:
        args = parser.parse_args(argv)
        if args.threshold is not None and (args.keys is None or args.threshold < 1):
            parser.error('--threshold requires --keys and must be at least 1')
    except SystemExit as exc:
        return int(exc.code)
    try:
        envelope = load_json(args.envelope)
        keys = load_keyset(args.keys) if args.keys is not None else None
        if args.payload_file is not None:
            with open(args.payload_file, 'rb') as source:
                expected = source.read()
        else:
            expected = None
        report = check_envelope(envelope, keys, args.threshold or 1, args.expected_payload_type, expected, args.strict)
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        print('error: ' + str(exc), file=sys.stderr)
        return 2
    print(format_json(report) if args.json else format_text(report))
    return 1 if report['verdict'] == 'fail' else 0


if __name__ == '__main__':
    sys.exit(main())
