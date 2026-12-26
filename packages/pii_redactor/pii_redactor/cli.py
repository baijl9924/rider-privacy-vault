"""CLI utility for pii-redactor."""

from __future__ import annotations

import argparse
import json
import sys

from pii_redactor.redactor import PIIRedactor


def main() -> int:
    parser = argparse.ArgumentParser(description="Redact Chinese & multilingual PII from text.")
    parser.add_argument("text", nargs="?", help="Input text (reads stdin if omitted).")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    args = parser.parse_args()

    text = args.text if args.text is not None else sys.stdin.read()
    redactor = PIIRedactor()
    res = redactor.redact(text)
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(res.redacted_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
