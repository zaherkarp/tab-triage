"""Read-only archive evidence and occurrence-preserving cleanup inventories."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import collect
import core
import destinations
from groups import GroupMap


def timestamp():
    return datetime.now(timezone.utc).isoformat()


class _Bookmarks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = set()

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.urls.update(v for k, v in attrs if k.lower() == "href" and v)


_URL_SPLIT = re.compile(r", (?=[a-z][a-z0-9+.-]*://)")


def parse_goodlinks_urls(text):
    """AppleScript prints a list as 'url, url, url'. A URL may itself contain
    ', ', so split only where the next piece starts with a scheme."""
    text = text.strip()
    return [u.strip() for u in _URL_SPLIT.split(text)] if text else []


def loose_key(url):
    """Scheme, www., fragment and a trailing slash ignored. Used only to
    recognise the same page in GoodLinks; never to dedupe tabs."""
    base = url.split("#", 1)[0]
    base = re.sub(r"^[a-z][a-z0-9+.-]*://(www\.)?", "", base, flags=re.I)
    return base.rstrip("/").replace("(", "%28").replace(")", "%29")


class GoodLinksLibrary:
    """One read of the GoodLinks library per review run (about a second for
    thousands of links), and none unless the config opts in."""

    def __init__(self, enabled, reader=None):
        self.enabled = enabled
        self.reader = reader or self._read
        self.loaded = False
        self.error = None
        self.exact = set()
        self.loose = set()

    @staticmethod
    def _read():
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "scripts", "goodlinks_urls.applescript")
        return parse_goodlinks_urls(collect.run_osascript(script, timeout=180))

    def _load(self):
        if self.loaded:
            return
        self.loaded = True
        try:
            urls = self.reader()
        except (collect.CollectError, OSError) as e:
            self.error = str(e)
            return
        self.exact = {core.url_key(u) for u in urls}
        self.loose = {loose_key(u) for u in urls}

    def find(self, url):
        """'exact', 'normalized' or None. None with .error set = unreadable."""
        if not self.enabled:
            return None
        self._load()
        if core.url_key(url) in self.exact:
            return "exact"
        return "normalized" if loose_key(url) in self.loose else None


class FileVerifier:
    """Cache file reads within one review, never across separate runs."""

    def __init__(self):
        self.files = {}

    def check(self, kind, path, url):
        path = os.path.abspath(os.path.expanduser(path))
        evidence = {"type": kind, "path": path, "saved_url": core.clean_url(url),
                    "verified": False, "attested": False, "checked_at": timestamp()}
        try:
            cache_key = (kind, path)
            if cache_key not in self.files:
                data = Path(path).read_bytes()
                text = data.decode("utf-8")
                if kind == "safari_bookmarks":
                    parser = _Bookmarks()
                    parser.feed(text)
                    links = parser.urls
                else:
                    links = set(destinations._LINK_URL_RE.findall(text))
                self.files[cache_key] = (links, hashlib.sha256(data).hexdigest())
            links, digest = self.files[cache_key]
            wanted = (evidence["saved_url"] if kind == "safari_bookmarks"
                      else core.md_escape_url(evidence["saved_url"]))
            found = wanted in links
            evidence.update(verified=found, sha256=digest,
                            reason="Saved link found in file" if found else "Exact saved link is missing")
        except (OSError, UnicodeError, ValueError) as e:
            evidence["reason"] = f"Cannot verify file: {e}"
        return evidence


def pending(kind, url, reason):
    return {"type": kind, "saved_url": core.clean_url(url), "verified": False, "attested": False,
            "checked_at": timestamp(), "reason": reason}


def _aware_time(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string with timezone")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp needs a timezone")
    return result


class ArchiveVerifier:
    """Legacy rows are routing history; verify actual destinations on every run."""

    def __init__(self, cfg, records=(), goodlinks_reader=None):
        self.cfg = cfg
        self.files = FileVerifier()
        self.goodlinks = GoodLinksLibrary(bool(cfg.get("goodlinks_verify", False)), goodlinks_reader)
        self.conn = None
        self.has_archives = False
        self.has_routed_at = False
        self.group_sources = {}
        for record in records:
            sources = self.group_sources.setdefault(core.url_key(record["url"]), [])
            if record["source"] not in sources:
                sources.append(record["source"])
        path = Path(cfg["ledger"]).expanduser()
        if path.exists():
            self.conn = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
            self.has_archives = self.conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='archives'").fetchone() is not None
            self.has_routed_at = any(r[1] == "routed_at" for r in self.conn.execute("PRAGMA table_info(routed)"))

    def close(self):
        if self.conn:
            self.conn.close()

    def lookup(self, url):
        if self.conn is None:
            return None, [], None
        if self.has_archives:
            row = self.conn.execute(
                "SELECT category, artifacts, recorded_at FROM archives WHERE url = ?", (url,)).fetchone()
            if row:
                return row[0], json.loads(row[1]), row[2]
        # Deliberately do not use url_key: a fragment variant is a different
        # cleanup target even though collection historically deduplicated it.
        at = "routed_at" if self.has_routed_at else "NULL"
        row = self.conn.execute(f"SELECT category, {at} FROM routed WHERE url = ?", (url,)).fetchone()
        return (row[0], [], row[1]) if row else (None, [], None)

    def goodlinks_evidence(self, category, url, routed_at):
        evidence = pending("goodlinks", url, "GoodLinks request acceptance does not confirm storage")
        match = self.goodlinks.find(url)
        if match:
            evidence.update(verified=True, match=match,
                            reason="Saved link found in the GoodLinks library"
                                   + (" (scheme, www or trailing slash differs)" if match == "normalized" else ""))
            return evidence
        if self.goodlinks.error:
            evidence["reason"] += f"; GoodLinks library unreadable: {self.goodlinks.error}"
        elif self.goodlinks.enabled:
            evidence["reason"] = "Not found in the GoodLinks library (it may have been saved under a redirected URL)"
        attestation = self.cfg["categories"][category].get("archive_attestation")
        if attestation is None:
            return evidence
        try:
            if not isinstance(attestation, dict) or any(
                    not isinstance(attestation.get(k), str) or not attestation[k].strip()
                    for k in ("by", "note")):
                raise ValueError("by and note are required")
            at = _aware_time(attestation.get("at"))
            cutoff = _aware_time(attestation.get("routed_through"))
            if cutoff > at:
                raise ValueError("routing cutoff must not follow the attestation timestamp")
        except ValueError as e:
            evidence["reason"] = f"Invalid owner attestation: {e}"
            return evidence
        try:
            routed = _aware_time(routed_at)
        except ValueError:
            evidence["reason"] = "Routing time unknown; owner attestation cannot cover this request"
            return evidence
        if routed <= cutoff:
            evidence.update(attested=True, attestation=dict(attestation),
                            reason="Owner attested; GoodLinks storage was not independently confirmed")
        else:
            evidence["reason"] = "Routing request is newer than the owner attestation cutoff"
        return evidence

    def file_evidence(self, url, kind, candidates):
        checked, seen = [], set()
        for actual_kind, path, origin in candidates:
            path = os.path.abspath(os.path.expanduser(path))
            key = (actual_kind, path)
            if key in seen:
                continue
            seen.add(key)
            evidence = self.files.check(actual_kind, path, url)
            evidence["origin"] = origin
            if evidence["verified"]:
                return evidence
            checked.append(evidence)
        if checked:
            evidence = checked[0]
            evidence["checked_paths"] = [e["path"] for e in checked]
            return evidence
        return pending(kind, url, "No saved artifact path recorded")

    def group_note_candidates(self, url, artifacts, tags):
        candidates = [(a["spec"]["type"], a["path"], "recorded") for a in artifacts
                      if a.get("path") and a.get("spec", {}).get("type") in destinations.TYPES
                      and a["spec"]["type"] != "goodlinks"]
        gmap = GroupMap(self.cfg.get("group_map", {}), self.cfg.get("group_tag_format", "tg/{group}"))
        # Collection merged source tags using url_key. Reconstruct possible
        # note paths with that key, but require an exact full saved link.
        for tag in list(tags) + self.group_sources.get(core.url_key(url), []):
            note = gmap.note_for([tag])
            if note:
                candidates.append(("group_list", destinations.resolve_path(note[1], self.cfg["vault_path"]), "configured"))
        return candidates

    def check(self, url, tags=()):
        category, artifacts, routed_at = self.lookup(url)
        sends = self.cfg["categories"].get(category, {}).get("send", [])
        if category == "skip" or not sends:
            return category, [pending("none", url, "No archived destination for this exact URL")]
        evidence = []
        for i, spec in enumerate(sends):
            kind = spec["type"]
            if kind == "goodlinks":
                evidence.append(self.goodlinks_evidence(category, url, routed_at))
                continue
            if kind == "group_list":
                evidence.append(self.file_evidence(url, kind, self.group_note_candidates(url, artifacts, tags)))
                continue
            candidates = [(kind, a["path"], "recorded") for a in artifacts
                          if a.get("index") == i and a.get("spec") == spec and a.get("path")]
            if kind in ("list", "media_list"):
                candidates.append((kind, destinations.resolve_path(spec["file"], self.cfg["vault_path"]), "configured"))
            if kind == "safari_bookmarks" and not candidates:
                missing = pending(kind, url, "Legacy bookmark route: no artifact recorded")
                missing["legacy"] = True
                evidence.append(missing)
                continue
            evidence.append(self.file_evidence(url, kind, candidates))
        return category, evidence


def build_manifest(records, cfg, snapshot, held_keys=(), goodlinks_reader=None):
    """IDs identify rows in this manifest, not live tabs or group objects."""
    records = list(records)
    verifier = ArchiveVerifier(cfg, records, goodlinks_reader)
    manifest_id = str(uuid.uuid4())
    items = []
    rules = core.TagRules(cfg)
    try:
        for index, record in enumerate(records, 1):
            url = record["url"]
            category, evidence = verifier.check(url, [record["source"]])
            verified = bool(evidence) and all(e["verified"] for e in evidence)
            attested = bool(evidence) and not verified and all(e["verified"] or e["attested"] for e in evidence)
            legacy = (not verified and not attested and any(e.get("legacy") for e in evidence)
                      and all(e["verified"] or e["attested"] or e.get("legacy") for e in evidence))
            held = core.url_key(url) in held_keys
            excluded = rules.should_skip(url) or category == "skip"
            policy = cfg["categories"].get(category, {}).get("close_tab", category != "skip")
            kept_domain = any(d.lower() in core.host_of(url) for d in cfg.get("close_tabs_keep_domains", []))
            archive_status = "verified" if verified else "attested" if attested else "legacy" if legacy else "pending"
            items.append({"occurrence_id": f"{manifest_id}:{index}", "ordinal": index,
                          "source": record["source"], "title": record["title"], "url": url,
                          "category": category, "archive_verified": verified, "archive_attested": attested,
                          "archive_legacy": legacy,
                          "status": "held" if held else "skipped" if excluded else archive_status,
                          "eligible_for_review": (verified or attested) and not held and not excluded and bool(policy) and not kept_domain,
                          "destinations": evidence, "live_target": None, "closure_approved": False})
    finally:
        verifier.close()
    return {"schema_version": 1, "manifest_id": manifest_id, "generated_at": timestamp(),
            "inventory_kind": "snapshot", "snapshot": snapshot,
            "requires_live_reconciliation": True, "closure_authorized": False,
            "items": items}
