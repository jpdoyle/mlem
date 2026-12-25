#!/usr/bin/env python3
"""Run the abstract model with a small, enforced memory budget."""

import os
from pathlib import Path
import resource
import subprocess
import sys


HERE = Path(__file__).resolve().parent
MEMORY_BYTES = 256 * 1024 * 1024
CPU_SECONDS = 30
EXPECTED = ["sat"] + ["unsat"] * 10


def limit_child() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))


def main() -> int:
    solver = os.environ.get("Z3", "z3")
    try:
        result = subprocess.run(
            [solver, "-smt2", str(HERE / "model.smt2")],
            capture_output=True,
            text=True,
            timeout=45,
            preexec_fn=limit_child,
            check=False,
        )
    except FileNotFoundError:
        print(f"Z3 not found: {solver}; run inside: nix shell nixpkgs#z3 -c ...", file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired:
        print("Z3 exceeded the 45-second wall-clock limit", file=sys.stderr)
        return 2

    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        print(f"Z3 exited with {result.returncode}", file=sys.stderr)
        return 2

    actual = result.stdout.strip().splitlines()
    if actual != EXPECTED:
        print("Unexpected solver output:", file=sys.stderr)
        print(result.stdout, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        print(f"Expected: {EXPECTED}", file=sys.stderr)
        return 1

    print("Z3 consistency check: sat")
    print("Z3 proved 10 negated properties: unsat")
    print(f"Child memory limit: {MEMORY_BYTES // (1024 * 1024)} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
