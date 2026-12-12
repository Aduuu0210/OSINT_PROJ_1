"""Relevance scoring, duplicate detection, and privacy-conscious prior-hit history."""
from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path
from typing import Iterable, List, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from .models import InvestigationReport, OSINTResult

_LOCK = threading.Lock()
_CONTEXT = re.compile(r"\b(profile|contact|account|official|location|report|news|organization|company|user)\b", re.I)
_NOISE = re.compile(r"\b(parked domain|domain for sale|buy this domain|seo services|seo agency|default page|lorem ipsum|coming soon|sponsored listing|generic directory)\b", re.I)
_PARKING_HOSTS = {"sedoparking.com", "parkingcrew.net", "afternic.com", "hugedomains.com"}


def normalize_url(url: str) -> str:
    """Canonicalize a URL for comparison without discarding meaningful paths."""
    try:
        parts = urlsplit((url or "").strip())
        if not parts.scheme or not parts.netloc:
            return ""
        host = parts.netloc.lower().removeprefix("www.")
        path = re.sub(r"/{2,}", "/", parts.path).rstrip("/")
        return urlunsplit((parts.scheme.lower(), host, path, "", ""))
    except Exception:
        return ""


def _target_exact(target: str, result: OSINTResult) -> bool:
    from .models import is_valid_hit
    return is_valid_hit(target, {"title": result.title, "snippet": result.snippet,
                                 "name": result.raw.get("name", ""),
                                 "phone": result.phone, "address": result.address})


def fingerprint(result: OSINTResult) -> str:
    """Stable candidate identity from canonical URL, else normalized content."""
    url = normalize_url(result.link)
    seed = "url:" + url if url else "content:" + " ".join(
        re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
        for s in (result.title, result.snippet[:220])
    )
    return hashlib.sha256(seed.encode("utf-8", "ignore")).hexdigest()


def _history_path(target: str, store_dir: str | Path | None = None) -> Path:
    base = Path(store_dir) if store_dir else Path(__file__).resolve().parent / "reports" / "hit_history"
    key = hashlib.sha256(target.strip().casefold().encode("utf-8")).hexdigest()[:24]
    return base / f"{key}.json"


def verify_report(report: InvestigationReport, *, store_dir: str | Path | None = None) -> dict:
    """Annotate each hit with conservative confidence and prior-seen status.

    Search-engine snippets are not independently authoritative; routine web hits
    are therefore capped below "verified". The verified label is reserved for a
    direct exact-account response from HIBP. History persists fingerprints only.
    """
    path = _history_path(report.target, store_dir)
    try:
        previous_order = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        if not isinstance(previous_order, list):
            previous_order = []
        previous = set(str(item) for item in previous_order)
    except (OSError, ValueError, TypeError):
        previous_order = []
        previous = set()
    seen_now: Set[str] = set()
    kept: List[OSINTResult] = []
    filtered = 0
    filtered_details: List[dict] = []
    for result in report.results:
        key = fingerprint(result)
        if key in seen_now:
            filtered += 1
            if len(filtered_details) < 50:
                filtered_details.append({"title": result.title, "link": result.link,
                    "status": "filtered_false_positive", "reason": "Duplicate/near-duplicate in this run."})
            continue
        seen_now.add(key)
        text = f"{result.title} {result.snippet} {result.address}"
        exact = _target_exact(report.target, result)
        score = 0.30 + (0.35 if exact else 0.0)
        reasons = ["target identity found in result text" if exact else "identity match is indirect"]
        if result.link and urlsplit(result.link).scheme == "https":
            score += 0.05
            reasons.append("HTTPS source URL")
        has_context = bool(_CONTEXT.search(text))
        if has_context:
            score += 0.10
            reasons.append("relevant context terms present")
        elif report.target_type == "name" and exact:
            score -= 0.15
            reasons.append("name match lacks corroborating person/profile context")
        host = urlsplit(result.link).hostname or ""
        if _NOISE.search(text) or any(host == parked or host.endswith("." + parked)
                                      for parked in _PARKING_HOSTS):
            score -= 0.45
            reasons.append("generic parked-domain/SEO boilerplate")
        # Independent-source corroboration among this run's candidates.
        corroborators = {urlsplit(r.link).hostname for r in report.results
                         if r is not result and urlsplit(r.link).hostname
                         and _target_exact(report.target, r)}
        if exact and host and any(h != host for h in corroborators):
            score += 0.10
            reasons.append("other source domains contain an exact target match")
        result.confidence = round(max(0.0, min(0.90, score)), 2)
        if result.module == "hibp_breach" and result.raw.get("account", "").casefold() == report.target.casefold():
            result.confidence = 1.0
            result.verification_status = "verified"
            reasons.append("exact account matched by Have I Been Pwned")
        elif result.confidence >= 0.70:
            result.verification_status = "probable"
        else:
            result.verification_status = "low_confidence"
        result.novelty = "seen_previously" if key in previous else "new"
        result.verification_reasons = reasons
        if "generic parked-domain/SEO boilerplate" in reasons and result.confidence < 0.35:
            result.verification_status = "filtered_false_positive"
            filtered += 1
            if len(filtered_details) < 50:
                filtered_details.append({"title": result.title, "link": result.link,
                    "status": result.verification_status, "confidence": result.confidence,
                    "reason": "; ".join(reasons)})
            continue
        kept.append(result)

    report.results = kept
    # Bound local history growth; deterministic trimming avoids unbounded cache files.
    all_keys = list(dict.fromkeys([*previous_order, *seen_now]))[-5000:]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK:
            path.write_text(json.dumps(all_keys, indent=2), encoding="utf-8")
    except OSError:
        # A read-only installation must still complete the investigation.
        report.metadata["history_store_error"] = "Prior-hit history could not be written."
    return {"duplicates_filtered": filtered, "previous_hits": len(previous),
            "new_hits": sum(1 for r in kept if r.novelty == "new"),
            "seen_previously": sum(1 for r in kept if r.novelty == "seen_previously"),
            "filtered_candidates": filtered_details}
