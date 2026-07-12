"""Command-line entry point for the research tooling.

    python -m heuricore_research entropy <file>
    python -m heuricore_research tune --clean <dir> --malicious <dir> --rules <dir>
    python -m heuricore_research suggest --malicious <dir> [--clean <dir>] --name MyRule
"""

from __future__ import annotations

import argparse
import json
import sys

from . import authoring, entropy, tune


def _cmd_entropy(args: argparse.Namespace) -> int:
    report = entropy.analyze_file(args.file)
    print(json.dumps(report, indent=2))
    return 0


def _cmd_tune(args: argparse.Namespace) -> int:
    result = tune.tune(args.clean, args.malicious, args.rules)
    print(f"samples: {result.n_clean} clean, {result.n_malicious} malicious")
    print(f"train accuracy: {result.train_accuracy:.3f}")
    print(f"confusion: {result.confusion}")
    print("\nlearned coefficients (raw):")
    for name, coef in result.coefficients.items():
        print(f"  {name:<14} {coef:+.4f}")
    print(f"  bias           {result.bias:+.4f}")
    print("\n" + result.to_toml_snippet())
    return 0


def _cmd_suggest(args: argparse.Namespace) -> int:
    ranked = authoring.suggest_strings(
        args.malicious,
        args.clean,
        min_prevalence=args.min_prevalence,
    )
    if not ranked:
        print("no discriminative strings found; try lowering --min-prevalence", file=sys.stderr)
        return 1
    print("# candidate strings (string, malicious_prevalence, clean_prevalence):", file=sys.stderr)
    for s, mp, cp in ranked:
        print(f"#   {mp:.2f}  {cp:.2f}  {s!r}", file=sys.stderr)
    rule = authoring.draft_rule(args.name, [s for s, _, _ in ranked], severity=args.severity)
    print(rule)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="heuricore_research")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ent = sub.add_parser("entropy", help="entropy report for a file")
    p_ent.add_argument("file")
    p_ent.set_defaults(func=_cmd_entropy)

    p_tune = sub.add_parser("tune", help="fit engine weights from labeled dirs")
    p_tune.add_argument("--clean", required=True)
    p_tune.add_argument("--malicious", required=True)
    p_tune.add_argument("--rules", required=True)
    p_tune.set_defaults(func=_cmd_tune)

    p_sug = sub.add_parser("suggest", help="suggest signature strings for a new rule")
    p_sug.add_argument("--malicious", required=True)
    p_sug.add_argument("--clean", default=None)
    p_sug.add_argument("--name", default="Suggested_Rule")
    p_sug.add_argument("--severity", default="medium", choices=["low", "medium", "high"])
    p_sug.add_argument("--min-prevalence", type=float, default=0.6, dest="min_prevalence")
    p_sug.set_defaults(func=_cmd_suggest)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
