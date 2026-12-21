"""Require a complete trusted-signer mutation run with at least 95% killed."""

import json
from pathlib import Path

if __name__ == "__main__":
    stats = json.loads(Path("mutants/mutmut-cicd-stats.json").read_text())
    total, killed = stats["total"], stats["killed"]
    print(f"Trusted signers: {killed}/{total} mutations killed")
    if (
        not total
        or killed + stats["survived"] != total
        or stats["check_was_interrupted_by_user"]
    ):
        raise SystemExit("Incomplete run. Inspect mutmut results.")
    if killed * 100 < 95 * total:
        raise SystemExit("Trusted signer mutation score below 95%")
