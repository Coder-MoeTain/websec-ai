"""Binary label contract shared by training, evaluation, and inference.

Index 0 is secure and index 1 is vulnerable. A vulnerable decision is taken when
the vulnerable-class probability is greater than or equal to the threshold.
"""

from __future__ import annotations

LABEL_SECURE = 0
LABEL_VULNERABLE = 1
LABEL_NAMES = {LABEL_SECURE: "secure", LABEL_VULNERABLE: "vulnerable"}


def classify_vulnerable(p_vulnerable: float, threshold: float) -> int:
    return LABEL_VULNERABLE if float(p_vulnerable) >= float(threshold) else LABEL_SECURE
