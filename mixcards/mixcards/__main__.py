"""Verify a saved game:  python -m mixcards verify game.mxt [--skip-shuffles]"""

import argparse
import sys

from .transcript import Transcript
from .verifier import verify_transcript


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(prog="python -m mixcards")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="recheck a saved transcript")
    v.add_argument("path")
    v.add_argument("--skip-shuffles", action="store_true", help="do not recheck shuffle proofs (fast)")
    args = ap.parse_args(argv)
    try:
        transcript = Transcript.load(args.path)
    except (OSError, ValueError) as e:
        print(f"cannot read transcript: {e}")
        return 2
    report = verify_transcript(transcript, check_shuffles=not args.skip_shuffles)
    print(report.summary())
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
