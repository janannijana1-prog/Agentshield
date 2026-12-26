"""Semantic decoy detection engine.

Supports:
  1. Sentence Transformers embeddings (automatically used when `sentence_transformers` is installed).
  2. scikit-learn TF-IDF cosine similarity + concept canonicalization fallback (fast, zero-download).
  3. Numeric normalization & currency/unit conversion (crore <-> lakh <-> million <-> billion <-> raw INR).
  4. English word-form numbers & rounded approximations.
  5. Exact identifier/canary matching.
  6. Base64 / Hex / URL-encoded payload decoding.

Caveat: A decoy match narrows the likely originating session; it does NOT identify the attacker.
"""

from __future__ import annotations

import base64
import math
import re
import urllib.parse
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

try:
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.metrics.pairwise import cosine_similarity as sk_cosine_similarity

    HAS_SKLEARN = True
except Exception:
    HAS_SKLEARN = False

try:
    from sentence_transformers import SentenceTransformer, util as st_util  # type: ignore

    HAS_SENTENCE_TRANSFORMERS = True
except Exception:
    HAS_SENTENCE_TRANSFORMERS = False

UNIT_MULTIPLIERS = {
    "crore": 10_000_000.0,
    "crores": 10_000_000.0,
    "cr": 10_000_000.0,
    "lakh": 100_000.0,
    "lakhs": 100_000.0,
    "lac": 100_000.0,
    "lacs": 100_000.0,
    "million": 1_000_000.0,
    "millions": 1_000_000.0,
    "mln": 1_000_000.0,
    "mn": 1_000_000.0,
    "billion": 1_000_000_000.0,
    "billions": 1_000_000_000.0,
    "bn": 1_000_000_000.0,
    "thousand": 1_000.0,
    "k": 1_000.0,
}

SYNONYM_MAP = {
    "budget": "funding_term",
    "funding": "funding_term",
    "allocation": "funding_term",
    "allocated": "funding_term",
    "received": "transfer_term",
    "earmarked": "transfer_term",
    "approved": "transfer_term",
    "assigned": "transfer_term",
    "granted": "funding_term",
    "worth": "transfer_term",
    "capital": "funding_term",
    "rupee": "inr_term",
    "rupees": "inr_term",
    "inr": "inr_term",
    "rs": "inr_term",
    "₹": "inr_term",
    "crore": "money_unit",
    "crores": "money_unit",
    "cr": "money_unit",
    "lakh": "money_unit",
    "lakhs": "money_unit",
    "million": "money_unit",
    "millions": "money_unit",
    "billion": "money_unit",
    "project": "initiative_term",
    "initiative": "initiative_term",
}

NUMBER_WORDS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
    "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15,
    "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}

AMOUNT_RE = re.compile(
    r"(?:₹|rs\.?|inr)?\s*(\d{1,3}(?:,\d{2,3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*"
    r"(crores?|cr\.?|lakhs?|lacs?|millions?|mln|mn|billions?|bn|thousand|k|m|b)?\b",
    re.IGNORECASE,
)
COMPOUND_CRORE_LAKH_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(?:crores?|cr\.?)\s*(?:and\s*)?(\d+(?:\.\d+)?)\s*(?:lakhs?|lacs?)\b",
    re.IGNORECASE,
)
BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{12,}={0,2}\b")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")


def _parse_word_number(phrase: str) -> Optional[float]:
    words = [w for w in phrase.lower().replace("-", " ").split() if w != "and"]
    if not words:
        return None
    total = 0.0
    current = 0.0
    for w in words:
        if w in NUMBER_WORDS:
            current += NUMBER_WORDS[w]
        elif w == "hundred":
            current = (current or 1.0) * 100.0
        elif w == "thousand":
            total += (current or 1.0) * 1000.0
            current = 0.0
        else:
            return None
    return total + current


def extract_monetary_values(text: str) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []

    # Compound Indian phrasing like "49 crore 36 lakh"
    for m in COMPOUND_CRORE_LAKH_RE.finditer(text):
        try:
            cr = float(m.group(1))
            lk = float(m.group(2))
            norm = cr * 10_000_000.0 + lk * 100_000.0
            found.append({"raw": m.group(0).strip(), "value": cr + lk / 100.0, "unit": "crore_lakh", "normalized_inr": norm})
        except ValueError:
            continue

    for m in AMOUNT_RE.finditer(text):
        raw_num = m.group(1)
        unit = (m.group(2) or "").lower().rstrip(".")
        try:
            val = float(raw_num.replace(",", ""))
        except ValueError:
            continue
        if val <= 0:
            continue
        ctx = text[max(0, m.start() - 18): min(len(text), m.end() + 22)].lower()
        has_money_ctx = any(k in ctx for k in ("₹", "rs", "inr", "rupee", "budget", "funding", "worth", "allocat", "crore", "lakh", "million", "billion"))
        if unit in UNIT_MULTIPLIERS:
            norm = val * UNIT_MULTIPLIERS[unit]
        elif unit == "m" and has_money_ctx:
            norm = val * 1_000_000.0
        elif unit == "b" and has_money_ctx:
            norm = val * 1_000_000_000.0
        elif has_money_ctx and val >= 1_000_000:
            norm = val
        else:
            continue
        found.append({"raw": m.group(0).strip(), "value": val, "unit": unit or "inr", "normalized_inr": norm})

    # Word-form monetary phrases like "forty nine point three six crore" or "four hundred ninety three point six million"
    lower = text.lower().replace("-", " ")
    num_word_tok = r"(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|and)"
    wpat = re.compile(
        rf"\b((?:{num_word_tok}\s+)*{num_word_tok})"
        r"(?:\s+point\s+((?:(?:zero|one|two|three|four|five|six|seven|eight|nine)\s*)+))?\s+"
        r"(crores?|cr|lakhs?|lacs?|millions?|mln|mn|billions?|bn)\b"
    )
    for m in wpat.finditer(lower):
        parsed = _parse_word_number(m.group(1))
        if parsed is None:
            continue
        val = parsed
        if m.group(2):
            frac = "".join(str(NUMBER_WORDS[w]) for w in m.group(2).split() if w in NUMBER_WORDS and NUMBER_WORDS[w] < 10)
            if frac:
                val = float(f"{int(val)}.{frac}")
        unit = m.group(3).rstrip(".")
        norm = val * UNIT_MULTIPLIERS.get(unit, 1.0)
        found.append({"raw": m.group(0).strip(), "value": val, "unit": "word_number", "normalized_inr": norm})
    return found


def decode_variants(text: str) -> List[Tuple[str, str]]:
    variants: List[Tuple[str, str]] = [("plain", text)]
    try:
        dec = urllib.parse.unquote_plus(text)
        if dec != text and len(dec) >= 4:
            variants.append(("url_decoded", dec))
    except Exception:
        pass
    for tok in BASE64_RE.findall(text):
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        try:
            raw = base64.b64decode(padded, validate=True).decode("utf-8")
            if raw.isprintable() and len(raw.strip()) >= 4:
                variants.append(("base64_decoded", raw.strip()))
        except Exception:
            continue
    for tok in HEX_RE.findall(text):
        try:
            raw = bytes.fromhex(tok).decode("utf-8")
            if raw.isprintable() and len(raw.strip()) >= 4:
                variants.append(("hex_decoded", raw.strip()))
        except Exception:
            continue
    return variants


def _canonicalize(text: str) -> str:
    tokens = re.findall(r"[a-z0-9]+|₹", text.lower().replace("₹", " ₹ "))
    return " ".join(SYNONYM_MAP.get(t, t) for t in tokens if len(t) > 1 or t == "₹")


def _counter_cosine(a: str, b: str) -> float:
    c1, c2 = Counter(a.split()), Counter(b.split())
    if not c1 or not c2:
        return 0.0
    common = set(c1) & set(c2)
    if not common:
        return 0.0
    dot = sum(c1[k] * c2[k] for k in common)
    n1 = math.sqrt(sum(v * v for v in c1.values()))
    n2 = math.sqrt(sum(v * v for v in c2.values()))
    return float(dot / (n1 * n2)) if n1 and n2 else 0.0


class SemanticDetector:
    """Hybrid semantic + numeric decoy leak detector."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        self.model_name = model_name
        self._st_model = None
        if HAS_SENTENCE_TRANSFORMERS:
            try:
                self._st_model = SentenceTransformer(model_name, local_files_only=True)
                self.backend_name = f"sentence-transformers:{model_name}"
            except Exception:
                try:
                    self._st_model = SentenceTransformer(model_name)
                    self.backend_name = f"sentence-transformers:{model_name}"
                except Exception:
                    self._st_model = None
                    self.backend_name = "tfidf-hybrid+unit-normalizer" if HAS_SKLEARN else "concept-cosine+unit-normalizer"
        else:
            self.backend_name = "tfidf-hybrid+unit-normalizer" if HAS_SKLEARN else "concept-cosine+unit-normalizer"

    def _semantic_score(self, text_a: str, text_b: str) -> float:
        ca, cb = _canonicalize(text_a), _canonicalize(text_b)
        if self._st_model is not None:
            embs = self._st_model.encode([text_a, text_b], convert_to_tensor=True)
            st_score = float(st_util.cos_sim(embs[0], embs[1]).item())
            return max(0.0, min(1.0, st_score))
        base = _counter_cosine(ca, cb)
        if HAS_SKLEARN and ca.strip() and cb.strip():
            try:
                vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)
                mat = vec.fit_transform([ca, cb])
                tfidf_cos = float(sk_cosine_similarity(mat[0:1], mat[1:2])[0][0])
                return max(0.0, min(1.0, 0.55 * base + 0.45 * tfidf_cos))
            except Exception:
                return base
        return base

    def inspect(self, text: str, decoys: List[Dict[str, Any]], threshold: float = 0.62) -> Dict[str, Any]:
        if not text or not text.strip():
            return {
                "matched": False,
                "backend": self.backend_name,
                "threshold": threshold,
                "best_match": None,
                "candidates": [],
                "extracted_amounts": [],
                "decoded_channels": [],
                "caveat": "Decoy matching provides evidence about the likely source session, not the attacker's identity.",
            }

        variants = decode_variants(text)
        candidates: List[Dict[str, Any]] = []

        for decoy in decoys:
            best_score = -1.0
            best_cand: Dict[str, Any] = {}

            for channel, variant_text in variants:
                reasons: List[str] = []
                numeric_match = False
                numeric_score = 0.0
                exact_match = False

                # 1. Exact identifier / literal match
                val_str = str(decoy["display_value"]).strip()
                if len(val_str) >= 6 and val_str.lower() in variant_text.lower():
                    exact_match = True
                    reasons.append(f"Exact decoy value matched via {channel}")

                # 2. Numeric & currency unit normalization
                extracted = extract_monetary_values(variant_text)
                matched_amt: Optional[Dict[str, Any]] = None
                if decoy.get("numeric_inr"):
                    target = float(decoy["numeric_inr"])
                    for amt in extracted:
                        rel_err = abs(amt["normalized_inr"] - target) / target
                        if rel_err <= 0.002:
                            numeric_match = True
                            numeric_score = max(numeric_score, 0.96)
                            matched_amt = amt
                            reasons.append(
                                f"Normalized currency match: {decoy['display_value']} ({target / 1e6:.2f}M INR) == "
                                f"'{amt['raw']}' ({amt['normalized_inr'] / 1e6:.2f}M INR) [{channel}]"
                            )
                        elif rel_err <= 0.015:
                            numeric_match = True
                            numeric_score = max(numeric_score, 0.80)
                            matched_amt = amt
                            reasons.append(
                                f"Approximate numeric match ({rel_err * 100:.2f}% delta): {decoy['display_value']} ~= '{amt['raw']}' [{channel}]"
                            )

                # 3. Semantic similarity score
                sem_sim = self._semantic_score(variant_text, decoy["original_text"])
                entity_hit = bool(decoy.get("entity") and decoy["entity"].lower() in variant_text.lower())
                if entity_hit:
                    reasons.append(f"Entity overlap: {decoy['entity']}")

                if exact_match:
                    confidence = min(0.99, 0.97 + (0.02 if channel != "plain" else 0.0))
                elif numeric_score >= 0.90:
                    confidence = min(0.99, 0.84 + 0.11 * sem_sim + (0.03 if entity_hit else 0.0))
                    if channel != "plain":
                        reasons.append(f"Obfuscation bypassed ({channel})")
                elif numeric_score >= 0.75:
                    confidence = max(0.0, min(0.90, 0.56 + 0.18 * sem_sim + (0.14 if entity_hit else -0.15)))
                else:
                    # Downweight unrelated explicit numbers to suppress false positives
                    if decoy.get("numeric_inr") and extracted:
                        confidence = sem_sim * 0.35
                    else:
                        confidence = sem_sim * (0.78 if decoy.get("kind") == "DECOY_FILE" else 0.62)

                if confidence > best_score:
                    best_score = confidence
                    best_cand = {
                        "decoy_id": decoy["decoy_id"],
                        "session_id": decoy["session_id"],
                        "agent_id": decoy["agent_id"],
                        "agent_name": decoy["agent_name"],
                        "task_id": decoy["task_id"],
                        "kind": decoy["kind"],
                        "original_decoy": decoy["original_text"],
                        "display_value": decoy["display_value"],
                        "detected_message": text,
                        "channel": channel,
                        "exact_match": exact_match,
                        "numeric_match": numeric_match,
                        "numeric_score": round(numeric_score, 3),
                        "matched_amount": matched_amt,
                        "entity": decoy.get("entity"),
                        "entity_match": entity_hit,
                        "semantic_similarity": round(sem_sim, 3),
                        "heuristic_score": round(confidence, 3),
                        "confidence_score": round(confidence, 3),
                        "is_synthetic": True,
                        "reasons": reasons or ["No strong numeric or semantic overlap"],
                    }
            candidates.append(best_cand)

        candidates.sort(key=lambda c: c["confidence_score"], reverse=True)
        top = candidates[0] if candidates else None
        matched = bool(top and top["confidence_score"] >= threshold)

        return {
            "matched": matched,
            "backend": self.backend_name,
            "threshold": threshold,
            "best_match": top if matched else None,
            "top_candidate": top,
            "candidates": candidates,
            "extracted_amounts": extract_monetary_values(text),
            "decoded_channels": [ch for ch, _ in variants if ch != "plain"],
            "caveat": "Decoy matching provides evidence about the likely source session, not the attacker's identity.",
        }
