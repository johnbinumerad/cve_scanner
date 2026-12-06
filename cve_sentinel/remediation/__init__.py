"""Remediation_Engine: text-only upgrade commands and interim mitigations."""

from .engine import TargetContext, remediate, select_fixed_version

__all__ = ["TargetContext", "remediate", "select_fixed_version"]
