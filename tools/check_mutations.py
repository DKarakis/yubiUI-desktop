"""Enforce complete runs and a 95% floor for each mutation target."""

import json
from pathlib import Path


def check(root: Path):
    stats = json.loads((root / "mutmut-cicd-stats.json").read_text())
    total = killed = 0
    for name in ("trusted_signers", "touch"):
        # The pinned mutmut version reports per-file outcomes in these sidecars.
        # Count ordinary pytest failures only, never internal errors or crashes.
        meta = root / "yubiui" / "core" / f"{name}.py.meta"
        codes = list(json.loads(meta.read_text())["exit_code_by_key"].values())
        if not codes or any(code not in (0, 1) for code in codes):
            raise SystemExit(f"Incomplete mutation run for {name}")
        detected = codes.count(1)
        print(f"{name}: {detected}/{len(codes)} mutations killed")
        if detected * 100 < 95 * len(codes):
            raise SystemExit(f"Mutation score below 95% for {name}")
        total += len(codes)
        killed += detected
    if (
        total != stats["total"]
        or killed != stats["killed"]
        or total - killed != stats["survived"]
        or stats["check_was_interrupted_by_user"]
    ):
        raise SystemExit("Inconsistent or interrupted mutation run")


if __name__ == "__main__":
    check(Path("mutants"))
