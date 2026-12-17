"""Threat intelligence source connectors."""

from research.threat_intel_incremental_v1.connectors.cisa_kev import CisaKevConnector
from research.threat_intel_incremental_v1.connectors.nvd import NvdConnector

CONNECTORS = {
    "nvd": NvdConnector,
    "cisa_kev": CisaKevConnector,
}

__all__ = ["CONNECTORS", "NvdConnector", "CisaKevConnector"]
