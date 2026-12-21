"""Offline, evidence-graded version -> CVE matching (see README, section 'CVE candidate matching')."""
from .matcher import match, index_info

__all__ = ["match", "index_info"]
