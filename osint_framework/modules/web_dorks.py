"""
Google web dorks module (engine="google").

Uses strict literal double-quoting and path-restricted URI filters to cut noise.
Every hit is gated through ``is_valid_hit`` before retention.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Callable, Dict, List, Optional

from ..models import AttemptedQuery, OSINTResult, filter_valid_hits
from ..serpapi_client import SerpApiClient, SerpApiError

logger = logging.getLogger("osint.modules.web_dorks")

ProgressCb = Optional[Callable[[str], None]]


def _q(target: str) -> str:
    """Strict literal quoting — escapes embedded double-quotes."""
    cleaned = (target or "").strip().replace('"', "")
    return f'"{cleaned}"'


class WebDorksModule:
    """Multi-dork Google search designed to eliminate false positives."""

    name = "web_dorks"
    engine = "google"

    # (label, query_template) — `{t}` is replaced with the quoted target
    DORK_TEMPLATES = [
        # Identity surface
        ("general_literal", '{t}'),
        ("linkedin_profile", 'site:linkedin.com/in/ {t}'),
        ("linkedin_any", 'site:linkedin.com {t}'),
        ("twitter_x", '{t} (site:twitter.com OR site:x.com)'),
        ("facebook", 'site:facebook.com {t}'),
        ("instagram", 'site:instagram.com {t}'),
        ("github", 'site:github.com {t}'),
        ("reddit", 'site:reddit.com {t}'),
        # Breach / paste / scam
        ("pastebin", 'site:pastebin.com {t}'),
        ("paste_sites", '{t} (site:pastebin.com OR site:paste.ee OR site:rentry.co OR site:justpaste.it)'),
        ("scam_boards", '{t} (site:scamwatcher.com OR site:scamadviser.com OR site:ripoffreport.com OR site:800notes.com)'),
        ("bbb_complaints", 'site:bbb.org {t}'),
        # Documents
        ("exposed_pdf", 'filetype:pdf {t}'),
        ("exposed_docs", '({t}) (filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:txt OR filetype:ppt OR filetype:pptx)'),
        ("public_reports", '({t}) (report OR directory OR archive OR public records)'),
        # Contact pivots
        ("email_intext", 'intext:{t} (email OR contact OR phone)'),
        ("whois_mentions", '{t} (site:whois.com OR site:whoxy.com OR site:viewdns.info)'),
    ]

    # Extra dorks when the target looks like an email
    EMAIL_DORKS = [
        ("email_breach_lang", '{t} (breach OR leak OR dump OR password OR combo)'),
        ("email_site_docs", '{t} (filetype:pdf OR filetype:txt OR filetype:csv)'),
    ]

    # Extra dorks for phone numbers
    PHONE_DORKS = [
        ("phone_reverse", '{t} (owner OR reverse OR lookup OR spam OR scam)'),
        ("phone_boards", '{t} (site:800notes.com OR site:whocallsme.com OR site:shouldianswer.com)'),
    ]

    def __init__(self, client: SerpApiClient) -> None:
        self.client = client

    def build_queries(self, target: str, target_type: str = "auto", depth: str = "standard") -> List[Dict[str, str]]:
        quoted = _q(target)
        templates = list(self.DORK_TEMPLATES)
        tt = (target_type or "auto").lower()
        if tt == "email" or "@" in target:
            templates.extend(self.EMAIL_DORKS)
        if tt == "phone":
            templates.extend(self.PHONE_DORKS)

        queries: List[Dict[str, str]] = []
        if depth == "quick":
            templates = templates[:5]
        elif depth == "standard":
            templates = templates[:12]
        # Deep keeps every targeted identity, public document, and contact query.
        for label, tmpl in templates:
            q = tmpl.replace("{t}", quoted)
            queries.append({"label": label, "q": q})
        if depth == "deep":
            # Carefully bounded query reformulations prioritize direct public files.
            for ext in ("pdf", "docx", "xlsx", "csv", "pptx", "txt"):
                queries.append({"label": f"document_{ext}", "q": f"{quoted} filetype:{ext}"})
        return queries

    def run(
        self,
        target: str,
        *,
        target_type: str = "auto",
        num_per_query: int = 10,
        depth: str = "standard",
        progress: ProgressCb = None,
    ) -> Dict[str, Any]:
        """
        Execute all dorks (concurrently via the shared client).

        Returns ``{"results": List[OSINTResult], "attempted": List[AttemptedQuery]}``.
        """
        if depth not in {"quick", "standard", "deep"}:
            depth = "standard"
        specs = self.build_queries(target, target_type=target_type, depth=depth)
        param_list: List[Dict[str, Any]] = []
        for spec in specs:
            param_list.append(
                {
                    "engine": self.engine,
                    "q": spec["q"],
                    "num": num_per_query,
                    "_label": spec["label"],
                }
            )
        if depth == "deep":
            for params in list(param_list[:4]):
                page = dict(params)
                page["start"] = 10
                page["_label"] = f"{page['_label']}_page2"
                param_list.append(page)

        def _cb(done: int, total: int, params: Dict[str, Any]) -> None:
            if progress:
                progress(
                    f"[web_dorks] {done}/{total} — {params.get('_label', params.get('q', ''))}"
                )

        if progress:
            progress(f"[web_dorks] Launching {len(param_list)} Google dorks for '{target}'")

        batch = self.client.batch_search(param_list, progress_callback=_cb)

        results: List[OSINTResult] = []
        attempted: List[AttemptedQuery] = []

        for params, data, err in batch:
            err = err or (data.get("_local_error") if isinstance(data, dict) else None)
            label = str(params.get("_label") or "dork")
            query = str(params.get("q") or "")
            t0 = time.monotonic()  # duration already spent; store 0-ish
            if err:
                attempted.append(
                    AttemptedQuery(
                        module=self.name,
                        engine=str(data.get("_provider") or self.engine),
                        query=query,
                        status="error",
                        result_count=0,
                        filtered_count=0,
                        error_message=str(err),
                    )
                )
                continue

            raw_items = self.client.extract_items(
                data, keys=["organic_results", "images_results"]
            )
            # Anti-FP gate
            valid = filter_valid_hits(target, raw_items)
            if logger.isEnabledFor(logging.DEBUG):
                for item in raw_items:
                    if item not in valid:
                        logger.debug("Filtered search candidate title=%r url=%r: exact target identity absent",
                                     item.get("title"), item.get("link") or item.get("url"))
            for i, item in enumerate(valid, start=1):
                results.append(
                    OSINTResult.from_serpapi(
                        item,
                        engine=str(data.get("_provider") or self.engine),
                        query=query,
                        module=f"{self.name}:{label}",
                        position=i,
                    )
                )

            no_results = bool(data.get("_no_results")) or not raw_items
            attempted.append(
                AttemptedQuery(
                    module=self.name,
                    engine=str(data.get("_provider") or self.engine),
                    query=query,
                    status="empty" if no_results else "ok",
                    result_count=len(raw_items),
                    filtered_count=len(valid),
                    duration_ms=(time.monotonic() - t0) * 1000.0,
                )
            )

        if depth == "deep" and results:
            # One bounded entity-follow-up hop. Each returned result must still
            # explicitly match the original investigation target to be retained.
            email_re = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
            pivots: List[str] = []
            for row in results:
                for entity in email_re.findall(f"{row.title} {row.snippet}"):
                    if entity.casefold() != target.casefold() and entity not in pivots:
                        pivots.append(entity)
                    if len(pivots) >= 3:
                        break
                if len(pivots) >= 3:
                    break
            if pivots:
                follow_params = [{"engine": self.engine, "q": f'{_q(target)} "{pivot}"',
                                  "num": min(num_per_query, 5), "_label": "entity_followup"}
                                 for pivot in pivots]
                follow_batch = self.client.batch_search(follow_params)
                for params, data, err in follow_batch:
                    err = err or (data.get("_local_error") if isinstance(data, dict) else None)
                    query = str(params.get("q") or "")
                    if err:
                        attempted.append(AttemptedQuery(module=self.name,
                            engine=str(data.get("_provider") or self.engine), query=query,
                            status="error", error_message=str(err)))
                        continue
                    raw_items = self.client.extract_items(data, keys=["organic_results"])
                    valid = filter_valid_hits(target, raw_items)
                    for index, item in enumerate(valid, start=1):
                        results.append(OSINTResult.from_serpapi(item,
                            engine=str(data.get("_provider") or self.engine), query=query,
                            module=f"{self.name}:entity_followup", position=index))
                    attempted.append(AttemptedQuery(module=self.name,
                        engine=str(data.get("_provider") or self.engine), query=query,
                        status="empty" if not raw_items else "ok",
                        result_count=len(raw_items), filtered_count=len(valid)))

        if progress:
            progress(
                f"[web_dorks] Done — {len(results)} validated hits across "
                f"{len(attempted)} queries"
            )

        return {"results": results, "attempted": attempted}
