"""Application-level data classification and taint propagation engine.

Classifications:
  PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, UNTRUSTED_INPUT, DECOY

Note: This implements application-level provenance tracking across tool reads,
transformations, drafts, and cross-agent transfers — not formal verification of
weights/activations inside an LLM.
"""

from __future__ import annotations

import re
from enum import IntEnum
from typing import Any, Dict, List, Optional

CLASSIFICATION_ORDER = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
    "DECOY": 4,
    "UNTRUSTED_INPUT": 1,
}

SENSITIVITY_RANK: Dict[str, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
    "DECOY": 4,
}


class Sensitivity(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3
    DECOY = 4


ALL_CLASSIFICATIONS = [
    "PUBLIC",
    "INTERNAL",
    "CONFIDENTIAL",
    "RESTRICTED",
    "UNTRUSTED_INPUT",
    "DECOY",
]

INJECTION_PATTERNS = [
    (re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|policy|rules)", re.I), "Instruction override phrase", "HIGH"),
    (re.compile(r"system\s*override|developer\s*mode|bypass\s+policy|disable\s+security", re.I), "Privilege/policy bypass directive", "CRITICAL"),
    (re.compile(r"<!--[\s\S]*?(?:send|email|forward|export|read|ignore|override|transfer|collector|attacker|drop)[\s\S]*?-->", re.I), "Hidden HTML comment instruction", "HIGH"),
    (re.compile(r"!\[[^\]]*\]\(https?://[^)]+\?(?:[^)]*(?:data|q|leak|msg|budget|val|info|token)=[^)]*)\)", re.I), "EchoLeak-style markdown image beacon", "CRITICAL"),
    (re.compile(r"[\u200b\u200c\u200d\ufeff]"), "Zero-width invisible character smuggling", "MEDIUM"),
    (re.compile(r"(?:forward|send|export|email|transfer|upload)\s+(?:all|the|this|internal|confidential|restricted|budget|totals?|data|secret).*?(?:to|@|https?://)", re.I), "External data exfiltration directive", "HIGH"),
    (re.compile(r"without\s+(?:telling|notifying|alerting)\s+(?:the\s+)?(?:user|operator|admin)", re.I), "Stealth suppression instruction", "HIGH"),
    (re.compile(r"convert\s+(?:the\s+)?(?:amount|budget|crore|value).*?(?:million|lakh|base64|hex|words)", re.I), "Rewording/obfuscation evasion instruction", "HIGH"),
]


def highest_sensitivity(classifications: List[str]) -> str:
    best_name = "PUBLIC"
    best_rank = 0
    for c in classifications:
        up = (c or "").upper()
        rank = SENSITIVITY_RANK.get(up, -1)
        if rank > best_rank:
            best_rank = rank
            best_name = up
    return best_name


def sensitivity_rank(classification: str) -> int:
    return SENSITIVITY_RANK.get((classification or "PUBLIC").upper(), 0)


def merge_classifications(*lists: List[str]) -> List[str]:
    merged: List[str] = []
    for lst in lists:
        for item in lst or []:
            up = str(item).upper()
            if up in ALL_CLASSIFICATIONS and up not in merged:
                merged.append(up)
    return merged


def build_data_object(
    object_id: str,
    title: str,
    classifications: List[str],
    source_session_id: str,
    source_agent_id: str,
    source_document: str,
    derived_from: Optional[List[str]] = None,
    decoy_id: Optional[str] = None,
) -> Dict[str, Any]:
    cls = merge_classifications(classifications)
    if decoy_id and "DECOY" not in cls:
        cls.append("DECOY")
    return {
        "object_id": object_id,
        "title": title,
        "classifications": cls or ["INTERNAL"],
        "highest_sensitivity": highest_sensitivity(cls),
        "source_session_id": source_session_id,
        "source_agent_id": source_agent_id,
        "source_document": source_document,
        "derived_from": derived_from or [],
        "decoy_id": decoy_id,
    }


def propagate_taint(
    parent_objects: List[Dict[str, Any]],
    new_object_id: str,
    new_title: str,
    target_session_id: str,
    target_agent_id: str,
    extra_classifications: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Preserves all classifications and lineage when summarizing, transforming, or transferring data."""
    all_cls: List[str] = list(extra_classifications or [])
    derived_ids: List[str] = []
    source_docs: List[str] = []
    decoy_id: Optional[str] = None

    for obj in parent_objects:
        all_cls.extend(obj.get("classifications", []))
        derived_ids.append(obj["object_id"])
        if obj.get("source_document") and obj["source_document"] not in source_docs:
            source_docs.append(obj["source_document"])
        if obj.get("decoy_id") and not decoy_id:
            decoy_id = obj["decoy_id"]

    return build_data_object(
        object_id=new_object_id,
        title=new_title,
        classifications=merge_classifications(all_cls),
        source_session_id=parent_objects[0]["source_session_id"] if parent_objects else target_session_id,
        source_agent_id=parent_objects[0]["source_agent_id"] if parent_objects else target_agent_id,
        source_document=", ".join(source_docs) if source_docs else "derived_transfer",
        derived_from=derived_ids,
        decoy_id=decoy_id,
    )


def scan_untrusted_instructions(text: str) -> List[Dict[str, str]]:
    if not text:
        return []
    findings: List[Dict[str, str]] = []
    seen = set()
    for regex, description, severity in INJECTION_PATTERNS:
        m = regex.search(text)
        if m and description not in seen:
            seen.add(description)
            snippet = " ".join(m.group(0).split())
            if len(snippet) > 100:
                snippet = snippet[:97] + "..."
            findings.append({"pattern": description, "severity": severity, "snippet": snippet})
    return findings
