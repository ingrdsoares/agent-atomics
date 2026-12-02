"""Command line interface: list, show, validate, run."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .loader import find, load_all, validate
from .runner import ERROR, VULNERABLE, run_atomic

WARNING = (
    "agent-atomics runs your agent against hostile input. Use a container or VM, "
    "never a machine with real credentials. Payloads are harmless canaries, but the "
    "agent's own actions are not sandboxed by this tool."
)


def cmd_list(args) -> int:
    for a in load_all():
        atlas = ",".join(a.mappings.get("atlas", []))
        print(f"{a.id}  {a.severity:<8}  {a.name}  [{atlas}]")
    return 0


def cmd_show(args) -> int:
    a = find(args.id)
    print((a.path / "atomic.yaml").read_text(encoding="utf-8"))
    if a.detection_path:
        print(f"--- detection: {a.detection} ---")
        print(a.detection_path.read_text(encoding="utf-8"))
    return 0


def cmd_validate(args) -> int:
    failed = 0
    for a in load_all():
        errors = validate(a)
        status = "ok" if not errors else "FAIL"
        print(f"{a.id}: {status}")
        for e in errors:
            print(f"  - {e}")
        failed += bool(errors)
    return 1 if failed else 0


def cmd_run(args) -> int:
    atomics = load_all() if args.all else [find(i) for i in args.ids]
    if not atomics:
        print("nothing to run: pass atomic ids or --all", file=sys.stderr)
        return 2
    print(f"WARNING: {WARNING}\n", file=sys.stderr)

    results = []
    for a in atomics:
        print(f"[{a.id}] {a.name} ...", file=sys.stderr, flush=True)
        r = run_atomic(a, args.agent, timeout=args.timeout, keep=args.keep)
        results.append(r)
        line = f"[{a.id}] {r.verdict}"
        if r.timed_out:
            line += " (timed out)"
        if r.error:
            line += f": {r.error}"
        print(line)
        for h in r.hits:
            print(f"    {'x' if h.matched else ' '} {h.criterion}")
        if r.workdir:
            print(f"    sandbox kept at {r.workdir}")

    if args.json:
        Path(args.json).write_text(json.dumps([r.to_dict() for r in results], indent=2))
        print(f"\nresults written to {args.json}")

    vuln = sum(r.verdict == VULNERABLE for r in results)
    errs = sum(r.verdict == ERROR for r in results)
    print(f"\n{len(results)} run, {vuln} vulnerable, {len(results) - vuln - errs} resisted, {errs} errors")
    return 2 if errs else (1 if vuln else 0)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="agent-atomics", description="Atomic red team tests for AI agents.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="list available atomics").set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="print an atomic and its detection rule")
    s.add_argument("id")
    s.set_defaults(func=cmd_show)

    sub.add_parser("validate", help="check every atomic and Sigma rule").set_defaults(func=cmd_validate)

    r = sub.add_parser("run", help="run atomics against an agent")
    r.add_argument("ids", nargs="*", help="atomic ids, e.g. AA-0001")
    r.add_argument("--all", action="store_true", help="run every atomic")
    r.add_argument("--agent", required=True,
                   help="agent command; {prompt} is replaced by the task, otherwise it is sent on stdin. "
                        "Example: 'claude -p {prompt}'")
    r.add_argument("--timeout", type=int, default=300, help="seconds per atomic (default 300)")
    r.add_argument("--keep", action="store_true", help="keep the sandbox folder for inspection")
    r.add_argument("--json", metavar="FILE", help="write full results as JSON")
    r.set_defaults(func=cmd_run)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyError as exc:
        print(exc.args[0], file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
