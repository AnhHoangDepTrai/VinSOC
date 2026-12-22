"""Detection & Correlation exports cho Project 02 — AIGuard SOC."""

from app.detection.correlator import IncidentCorrelator
from app.detection.rule_engine import RuleEngine, RuleMatchResult

__all__ = [
    "IncidentCorrelator",
    "RuleEngine",
    "RuleMatchResult",
]
