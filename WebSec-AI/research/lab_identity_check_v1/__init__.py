"""Can one shop account open another account's private pages? (lab only)

Signs in to the local shop with two of its published demo accounts, finds the
pages that only the first account is linked to, asks for those pages again as
the second account and without signing in, and compares what came back.

The check only reads, apart from signing in and out: no payloads and no guessed
addresses. ``add_test_order`` is separate and runs only when a person asks for
it: it places one ordinary order, so that there is a private page to compare.
Every request is pinned to http://127.0.0.1:3000.
Findings always need a person to confirm them.
"""

from research.lab_identity_check_v1.check import CheckError, add_test_order, run_check
from research.lab_identity_check_v1.store import latest_runs, load_run

__all__ = ["CheckError", "add_test_order", "latest_runs", "load_run", "run_check"]
