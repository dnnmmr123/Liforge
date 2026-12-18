#!/usr/bin/env python3
"""Расширенный OSINT-пайплайн: импорт, аудит в SQLite, кэш/retry, DNS/RDAP/CT и экспорт."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sqlite3
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

try:
    from banner import print_banner
except ImportError:
    def print_banner(no_banner: bool = False, theme: str = "cyan", stream=sys.stderr) -> None:
        return None

DEFAULT_TEMPLATES = (
    "first.last",
    "f.last",
    "flast",
    "firstl",
    "first_last",
    "last.first",
    "first",
    "lastf",
)

DEFAULT_SOURCES = ("dorks", "doh", "crtsh", "rdap", "github")

CYRILLIC_MAP = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}

SURNAME_PREFIXES = {
    "al", "el", "bin", "ibn", "da", "de", "del", "della", "di", "do", "dos",
    "du", "la", "le", "mc", "mac", "o", "st", "van", "von", "der", "den",
}

TITLE_TOKENS = {
    "phd", "md", "mba", "msc", "bsc", "dr", "mr", "mrs", "ms", "prof",
    "cpa", "cfa", "pmp", "cissp", "jr", "sr", "ii", "iii", "iv", "esq",
}

NOISE_NAME_PATTERNS = (
    re.compile(r"\b(hiring|recruiting|careers|team|support|admin|info|hr)\b", re.I),
    re.compile(r"https?://|www\.", re.I),
)

PROVIDER_HINTS: tuple[tuple[str, str], ...] = (
    ("_spf.google.com", "Google Workspace"),
    ("spf.protection.outlook.com", "Microsoft 365"),
    ("zoho.com", "Zoho Mail"),
    ("protonmail.ch", "Proton Mail"),
    ("sendgrid.net", "SendGrid"),
    ("mailgun.org", "Mailgun"),
    ("amazonses.com", "Amazon SES"),
    ("yandex.net", "Yandex 360"),
    ("yahoodns.net", "Yahoo Mail"),
    ("mimecast.com", "Mimecast"),
    ("proofpoint.com", "Proofpoint"),
)

TOKEN_PATTERN = re.compile(r"\{?(first|last|middle|f|l|m)\}?")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class PersonRecord:
    full_name: str
    role: str = ""
    company: str = ""
    location: str = ""
    profile_url: str = ""
    known_email: str = ""
    source: str = "input"

    @property
    def person_key(self) -> str:
        norm_name = re.sub(r"\s+", " ", self.full_name.strip().lower())
        norm_company = re.sub(r"\s+", " ", self.company.strip().lower())
        raw = f"{norm_name}|{norm_company}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    @property
    def snapshot_hash(self) -> str:
        payload = json.dumps(
            {
                "full_name": self.full_name.strip(),
                "role": self.role.strip(),
                "company": self.company.strip(),
                "location": self.location.strip(),
                "profile_url": self.profile_url.strip(),
                "known_email": self.known_email.strip().lower(),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ParsedName:
    first: str
    middle: str
    last: str
    last_hyphenated: str
    confidence: float
    flags: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CandidateHandle:
    value: str
    template: str
    confidence: float


@dataclass(frozen=True)
class SourceFinding:
    source: str
    category: str
    target: str
    value: str
    confidence: float = 0.7
    metadata: dict[str, object] = field(default_factory=dict)

    @property
    def finding_key(self) -> str:
        raw = f"{self.source}|{self.category}|{self.target}|{self.value}".lower()
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def transliterate_slug(value: str, keep_hyphen: bool = False) -> str:
    text = value.strip().lower().replace("’", "'").replace("`", "'")
    text = "".join(CYRILLIC_MAP.get(ch, ch) for ch in text)
    normalized = unicodedata.normalize("NFKD", text)
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii")
    if keep_hyphen:
        ascii_text = re.sub(r"[^a-z0-9-]+", "-", ascii_text)
        return re.sub(r"-{2,}", "-", ascii_text).strip("-")
    return re.sub(r"[^a-z0-9]+", "", ascii_text)


def is_noise_name(full_name: str) -> bool:
    stripped = full_name.strip()
    if len(stripped) < 3 or sum(ch.isalpha() for ch in stripped) < 3:
        return True
    return any(pat.search(stripped) for pat in NOISE_NAME_PATTERNS)


def split_name(full_name: str) -> ParsedName | None:
    if is_noise_name(full_name):
        return None

    head = full_name.split(",", 1)[0]
    head = re.sub(r"\([^)]*\)|\[[^\]]*\]", " ", head)
    raw_tokens = [t.strip(".,;:/") for t in re.split(r"[\s]+", head.strip()) if t.strip(".,;:/")]

    tokens: list[str] = []
    flags: list[str] = []
    for tok in raw_tokens:
        if tok.lower().rstrip(".") in TITLE_TOKENS:
            flags.append("title_stripped")
            continue
        tokens.append(tok)

    if len(tokens) < 2:
        return None

    surname_start = len(tokens) - 1
    while surname_start - 1 >= 1 and tokens[surname_start - 1].lower() in SURNAME_PREFIXES:
        surname_start -= 1
        flags.append("surname_prefix")

    given_tokens = tokens[:surname_start]
    surname_tokens = tokens[surname_start:]
    if not given_tokens or not surname_tokens:
        return None

    first_raw = given_tokens[0]
    middle_raw = " ".join(given_tokens[1:]) if len(given_tokens) > 1 else ""
    last_raw = " ".join(surname_tokens)

    first = transliterate_slug(first_raw)
    middle = transliterate_slug(middle_raw)
    last = transliterate_slug(last_raw)
    last_hyphen = transliterate_slug(last_raw, keep_hyphen=True)

    if not first or not last or len(first) < 2 or len(last) < 2:
        return None

    if "-" in last_raw or " " in last_raw:
        flags.append("compound_surname")
    if any(ord(ch) > 127 for ch in full_name):
        flags.append("non_ascii")

    confidence = 0.95
    if "non_ascii" in flags:
        confidence -= 0.12
    if "compound_surname" in flags:
        confidence -= 0.08
    if len(tokens) > 4:
        confidence -= 0.10
    confidence = round(max(0.45, min(1.0, confidence)), 2)

    return ParsedName(
        first=first,
        middle=middle,
        last=last,
        last_hyphenated=last_hyphen or last,
        confidence=confidence,
        flags=tuple(dict.fromkeys(flags)),
    )


def render_template(template: str, parsed: ParsedName, use_hyphen_last: bool = False) -> str:
    tpl = template.strip().lower()
    last_val = parsed.last_hyphenated if use_hyphen_last else parsed.last
    presets = {
        "flast": f"{parsed.first[0]}{last_val}",
        "firstl": f"{parsed.first}{last_val[0]}",
        "lastf": f"{last_val}{parsed.first[0]}",
        "f.last": f"{parsed.first[0]}.{last_val}",
        "first.last": f"{parsed.first}.{last_val}",
        "first_last": f"{parsed.first}_{last_val}",
        "last.first": f"{last_val}.{parsed.first}",
    }
    if tpl in presets:
        rendered = presets[tpl]
    else:
        values = {
            "first": parsed.first,
            "last": last_val,
            "middle": parsed.middle,
            "f": parsed.first[0],
            "l": last_val[0],
            "m": parsed.middle[0] if parsed.middle else "",
        }
        rendered = TOKEN_PATTERN.sub(lambda m: values[m.group(1)], tpl)
    return re.sub(r"[^a-z0-9._-]+", "", rendered).strip("._-")


def infer_dominant_template(records: Iterable[PersonRecord]) -> str | None:
    """Пытается определить шаблон email по известным адресам в выборке."""
    counts: Counter[str] = Counter()
    for rec in records:
        email = rec.known_email.strip().lower()
        if "@" not in email:
            continue
        local, _ = email.split("@", 1)
        parsed = split_name(rec.full_name)
        if not parsed:
            continue
        for tpl in DEFAULT_TEMPLATES:
            if render_template(tpl, parsed) == local:
                counts[tpl] += 1
    return counts.most_common(1)[0][0] if counts else None


def build_candidates(
    parsed: ParsedName,
    templates: list[str],
    domain: str | None = None,
    preferred_template: str | None = None,
    min_confidence: float = 0.0,
) -> list[CandidateHandle]:
    clean_domain = domain.strip().lstrip("@").lower() if domain else None
    weights = {
        "first.last": 0.92,
        "f.last": 0.85,
        "flast": 0.82,
        "first_last": 0.78,
        "firstl": 0.74,
        "last.first": 0.70,
        "lastf": 0.65,
        "first": 0.55,
    }
    best_by_value: dict[str, CandidateHandle] = {}

    for tpl in templates:
        variants = [(render_template(tpl, parsed, use_hyphen_last=False), 1.0)]
        if parsed.last_hyphenated != parsed.last:
            variants.append((render_template(tpl, parsed, use_hyphen_last=True), 0.93))

        base_w = weights.get(tpl.lower(), 0.72)
        if preferred_template and tpl.lower() == preferred_template.lower():
            base_w = min(1.0, base_w + 0.08)

        for handle, mult in variants:
            if not handle:
                continue
            value = f"{handle}@{clean_domain}" if clean_domain else handle
            score = round(parsed.confidence * base_w * mult, 3)
            if score < min_confidence:
                continue
            prev = best_by_value.get(value)
            if prev is None or score > prev.confidence:
                best_by_value[value] = CandidateHandle(value=value, template=tpl, confidence=score)

    return sorted(best_by_value.values(), key=lambda c: (-c.confidence, c.value))


def _row_to_record(row: dict[str, str], default_company: str, source: str) -> PersonRecord | None:
    norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
    name = (
        norm.get("full_name")
        or norm.get("name")
        or norm.get("occupation_name")
        or norm.get("employee")
        or ""
    )
    if not name:
        return None
    return PersonRecord(
        full_name=name,
        role=norm.get("role") or norm.get("occupation") or norm.get("title") or norm.get("headline") or "",
        company=norm.get("company") or norm.get("organization") or default_company,
        location=norm.get("location") or norm.get("region") or "",
        profile_url=norm.get("profile_url") or norm.get("url") or norm.get("linkedin_url") or "",
        known_email=norm.get("email") or norm.get("known_email") or "",
        source=source,
    )


def load_records(input_path: Path, default_company: str) -> list[PersonRecord]:
    if not input_path.exists():
        raise FileNotFoundError(f"Входной файл не найден: {input_path}")

    suffix = input_path.suffix.lower()
    records: list[PersonRecord] = []

    if suffix == ".json":
        data = json.loads(input_path.read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else data.get("employees", [])
        for row in items:
            if not isinstance(row, dict):
                continue
            rec = _row_to_record(
                {k: str(v) for k, v in row.items() if v is not None},
                default_company,
                input_path.name,
            )
            if rec:
                records.append(rec)
    elif suffix == ".jsonl":
        for line in input_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if isinstance(row, dict):
                rec = _row_to_record(
                    {k: str(v) for k, v in row.items() if v is not None},
                    default_company,
                    input_path.name,
                )
                if rec:
                    records.append(rec)
    elif suffix == ".csv":
        with input_path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                rec = _row_to_record(row, default_company, input_path.name)
                if rec:
                    records.append(rec)
    else:
        raise ValueError("Поддерживаются только .csv, .json и .jsonl")

    return records


def filter_records(
    records: Iterable[PersonRecord],
    role_pattern: str | None = None,
    exclude_pattern: str | None = None,
) -> list[PersonRecord]:
    role_re = re.compile(role_pattern, re.I) if role_pattern else None
    excl_re = re.compile(exclude_pattern, re.I) if exclude_pattern else None
    out: list[PersonRecord] = []
    seen_keys: set[str] = set()

    for rec in records:
        haystack = f"{rec.full_name} {rec.role} {rec.company}"
        if role_re and not role_re.search(rec.role):
            continue
        if excl_re and excl_re.search(haystack):
            continue
        if rec.person_key in seen_keys:
            continue
        seen_keys.add(rec.person_key)
        out.append(rec)
    return out


def _parse_retry_after(headers: object) -> float | None:
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    try:
        val = float(str(raw).strip())
        return max(0.0, min(val, 30.0))
    except ValueError:
        return None


def default_http_fetch(
    url: str,
    timeout: float = 8.0,
    headers: dict[str, str] | None = None,
    retries: int = 2,
    backoff_base: float = 0.5,
    sleeper: Callable[[float], None] = time.sleep,
) -> bytes:
    req_headers = {"User-Agent": "li-forge-osint/0.6 (+https://github.com/example/li-forge)"}
    if headers:
        req_headers.update(headers)

    last_exc: BaseException | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=req_headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            last_exc = exc
            retryable = exc.code == 429 or exc.code >= 500
            if not retryable or attempt >= retries:
                raise
            delay = _parse_retry_after(exc.headers)
            if delay is None:
                delay = backoff_base * (2**attempt)
            sleeper(delay)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_exc = exc
            if attempt >= retries:
                raise
            sleeper(backoff_base * (2**attempt))

    assert last_exc is not None
    raise last_exc


class CachedHttpFetcher:
    """HTTP-клиент с TTL-кэшем в SQLite и повторами с экспоненциальным backoff."""

    def __init__(
        self,
        conn: sqlite3.Connection | None = None,
        ttl_seconds: int = 86400,
        retries: int = 2,
        backoff_base: float = 0.5,
        enabled: bool = True,
        raw_fetcher: Callable[[str, float, dict[str, str] | None], bytes] | None = None,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.conn = conn
        self.ttl_seconds = max(0, ttl_seconds)
        self.retries = max(0, retries)
        self.backoff_base = max(0.0, backoff_base)
        self.enabled = enabled and conn is not None and self.ttl_seconds > 0
        self.raw_fetcher = raw_fetcher
        self.clock = clock
        self.hits = 0
        self.misses = 0

    @staticmethod
    def _cache_key(url: str, headers: dict[str, str] | None) -> str:
        header_sig = json.dumps(sorted((headers or {}).items()), ensure_ascii=False)
        return hashlib.sha256(f"{url}|{header_sig}".encode("utf-8")).hexdigest()

    def fetch(self, url: str, timeout: float = 8.0, headers: dict[str, str] | None = None) -> bytes:
        now = self.clock()
        key = self._cache_key(url, headers)

        if self.enabled and self.conn is not None:
            row = self.conn.execute(
                "SELECT body, expires_at FROM http_cache WHERE url_key = ?",
                (key,),
            ).fetchone()
            if row is not None and int(row[1]) > now:
                self.hits += 1
                body = row[0]
                return body if isinstance(body, bytes) else bytes(body)

        self.misses += 1
        if self.raw_fetcher is not None:
            last_exc: BaseException | None = None
            data: bytes | None = None
            for attempt in range(self.retries + 1):
                try:
                    data = self.raw_fetcher(url, timeout, headers)
                    break
                except Exception as exc:
                    last_exc = exc
                    if attempt >= self.retries:
                        raise
                    time.sleep(self.backoff_base * (2**attempt))
            if data is None:
                assert last_exc is not None
                raise last_exc
        else:
            data = default_http_fetch(
                url,
                timeout=timeout,
                headers=headers,
                retries=self.retries,
                backoff_base=self.backoff_base,
            )

        if self.enabled and self.conn is not None:
            expires_at = now + self.ttl_seconds
            self.conn.execute(
                """
                INSERT INTO http_cache (url_key, url, status_code, body, fetched_at, expires_at)
                VALUES (?, ?, 200, ?, ?, ?)
                ON CONFLICT(url_key) DO UPDATE SET
                    status_code = excluded.status_code,
                    body = excluded.body,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (key, url, sqlite3.Binary(data), now, expires_at),
            )
            self.conn.commit()

        return data


def _clean_txt_record(raw: str) -> str:
    return raw.strip().strip('"').replace('" "', "").strip()


def parse_spf_record(txt: str) -> dict[str, object] | None:
    cleaned = _clean_txt_record(txt)
    if not re.match(r"^v=spf1\b", cleaned, re.I):
        return None

    tokens = cleaned.split()
    includes: list[str] = []
    mechanisms: list[str] = []
    providers: list[str] = []
    all_qualifier: str | None = None

    for tok in tokens[1:]:
        low = tok.lower()
        if low.startswith("include:"):
            inc = tok.split(":", 1)[1].strip()
            includes.append(inc)
            for hint, provider in PROVIDER_HINTS:
                if hint in inc.lower() and provider not in providers:
                    providers.append(provider)
        elif re.fullmatch(r"[+\-~?]?all", low):
            all_qualifier = low if low[0] in "+-~?" else f"+{low}"
        else:
            mechanisms.append(tok)

    return {
        "version": "spf1",
        "includes": includes,
        "providers": providers,
        "mechanisms": mechanisms,
        "all_qualifier": all_qualifier,
        "raw": cleaned,
    }


def parse_dmarc_record(txt: str) -> dict[str, object] | None:
    cleaned = _clean_txt_record(txt)
    if "v=dmarc1" not in cleaned.lower():
        return None

    tags: dict[str, str] = {}
    for part in cleaned.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]
    pct_raw = tags.get("pct", "100")
    try:
        pct_raw = tags.get("pct", "100")
    try:
        pct = int(pct_raw)
    except ValueError:
        pct = 100

    return {
        "version": tags.get("v", "DMARC1"),
        "policy": tags.get("p", "none").lower(),
        "subdomain_policy": tags.get("sp", "").lower() or None,
        "pct": pct,
        "rua": rua,
        "ruf": ruf,
        "raw": cleaned,
    }


def build_search_dorks(company: str, domain: str | None) -> list[SourceFinding]:
    findings: list[SourceFinding] = []
    comp = company.strip()
    dom = domain.strip().lstrip("@").lower() if domain else ""

    queries: list[tuple[str, str]] = []
    if comp:
        queries.extend([
            ("linkedin_xray", f'site:linkedin.com/in/ "{comp}"'),
            ("linkedin_sec_xray", f'site:linkedin.com/in/ "{comp}" (security OR soc OR devops OR sre)'),
            ("linkedin_exec_xray", f'site:linkedin.com/in/ "{comp}" (cto OR ciso OR founder OR vp OR director)'),
            ("github_org_dork", f'site:github.com "{comp}"'),
            ("docs_leak_dork", f'"{comp}" (filetype:pdf OR filetype:xlsx OR filetype:csv) ("email" OR "directory")'),
        ])
    if dom:
        queries.extend([
            ("email_dork", f'"@{dom}"'),
            ("subdomain_dork", f'site:*.{dom} -www'),
            ("paste_dork", f'"{dom}" (site:pastebin.com OR site:gist.github.com)'),
            ("exposed_configs", f'site:{dom} (ext:env OR ext:yml OR ext:yaml OR ext:json OR ext:bak)'),
        ])

    target = dom or comp or "target"
    for category, q in queries:
        findings.append(
            SourceFinding(
                source="dorks",
                category=category,
                target=target,
                value=q,
                confidence=0.8,
                metadata={"type": "search_dork"},
            )
        )
    return findings


def build_github_dorks(company: str, domain: str | None) -> list[SourceFinding]:
    """Генерирует целенаправленные запросы для GitHub Code/Org OSINT."""
    findings: list[SourceFinding] = []
    comp = company.strip()
    dom = domain.strip().lstrip("@").lower() if domain else ""
    target = dom or comp
    if not target:
        return findings

    queries: list[tuple[str, str]] = []
    if dom:
        queries.extend([
            ("gh_domain_ref", f'"{dom}"'),
            ("gh_mail_config", f'"{dom}" (smtp OR mail OR api_key OR webhook)'),
            ("gh_ci_cd", f'"{dom}" (filename:.env OR filename:docker-compose OR filename:gitlab-ci)'),
        ])
    if comp:
        queries.extend([
            ("gh_org_search", f'org:{re.sub(r"[^a-zA-Z0-9-]", "", comp).lower()}'),
            ("gh_author_hint", f'"{comp}" (author OR maintainer OR security.md)'),
        ])

    for category, q in queries:
        encoded = urllib.parse.quote(q)
        findings.append(
            SourceFinding(
                source="github",
                category=category,
                target=target,
                value=q,
                confidence=0.78,
                metadata={"search_url": f"https://github.com/search?q={encoded}&type=code"},
            )
        )
    return findings


def fetch_doh_records(domain: str, record_type: str, fetcher: CachedHttpFetcher) -> list[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(record_type)}"
    raw = fetcher.fetch(url, headers={"Accept": "application/dns-json"})
    data = json.loads(raw.decode("utf-8", errors="ignore"))
    out: list[str] = []
    for ans in data.get("Answer", []) or []:
        if ans.get("data"):
            out.append(str(ans["data"]))
    return out


def collect_doh_findings(domain: str, fetcher: CachedHttpFetcher) -> list[SourceFinding]:
    dom = domain.strip().lstrip("@").lower()
    if not dom:
        return []
    findings: list[SourceFinding] = []
    try:
        root_txt = fetch_doh_records(dom, "TXT", fetcher)
        for rec in root_txt:
            spf = parse_spf_record(rec)
            if spf:
                findings.append(
                    SourceFinding(
                        source="doh",
                        category="spf",
                        target=dom,
                        value=str(spf["raw"]),
                        confidence=0.95,
                        metadata=spf,
                    )
                )
        dmarc_txt = fetch_doh_records(f"_dmarc.{dom}", "TXT", fetcher)
        for rec in dmarc_txt:
            dmarc = parse_dmarc_record(rec)
            if dmarc:
                findings.append(
                    SourceFinding(
                        source="doh",
                        category="dmarc",
                        target=f"_dmarc.{dom}",
                        value=str(dmarc["raw"]),
                        confidence=0.95,
                        metadata=dmarc,
                    )
                )
        mx_records = fetch_doh_records(dom, "MX", fetcher)
        for mx in mx_records:
            cleaned_mx = mx.strip().rstrip(".")
            providers = [p for hint, p in PROVIDER_HINTS if hint in cleaned_mx.lower()]
            findings.append(
                SourceFinding(
                    source="doh",
                    category="mx",
                    target=dom,
                    value=cleaned_mx,
                    confidence=0.92,
                    metadata={"providers": providers},
                )
            )
    except Exception as exc:
        print(f"[!] DoH error for {dom}: {exc}", file=sys.stderr)
    return findings


def collect_crtsh_findings(domain: str, fetcher: CachedHttpFetcher, limit: int = 50) -> list[SourceFinding]:
    dom = domain.strip().lstrip("@").lower()
    if not dom or limit <= 0:
        return []
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json"
    findings: list[SourceFinding] = []
    seen: set[str] = set()
    try:
        raw = fetcher.fetch(url, timeout=15.0)
        data = json.loads(raw.decode("utf-8", errors="ignore"))
        for entry in data:
            name_value = str(entry.get("name_value", ""))
            for line in name_value.splitlines():
                sub = line.strip().lower().lstrip("*.")
                if not sub or not sub.endswith(dom) or sub in seen:
                    continue
                seen.add(sub)
                findings.append(
                    SourceFinding(
                        source="crtsh",
                        category="subdomain",
                        target=dom,
                        value=sub,
                        confidence=0.85,
                        metadata={"issuer": str(entry.get("issuer_name", ""))},
                    )
                )
                if len(findings) >= limit:
                    return findings
    except Exception as exc:
        print(f"[!] crt.sh error for {dom}: {exc}", file=sys.stderr)
    return findings


def collect_rdap_findings(domain: str, fetcher: CachedHttpFetcher) -> list[SourceFinding]:
    """Собирает базовые регистрационные метаданные домена через RDAP."""
    dom = domain.strip().lstrip("@").lower()
    if not dom:
        return []
    url = f"https://rdap.org/domain/{urllib.parse.quote(dom)}"
    findings: list[SourceFinding] = []
    try:
        raw = fetcher.fetch(url, timeout=12.0, headers={"Accept": "application/rdap+json"})
        data = json.loads(raw.decode("utf-8", errors="ignore"))
        ns_list = [
            str(ns.get("ldhName", "")).lower()
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        statuses = [str(s) for s in (data.get("status") or [])]
        registrar = ""
        for ent in data.get("entities") or []:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
        if ns_list:
            findings.append(
                SourceFinding(
                    source="rdap",
                    category="nameservers",
                    target=dom,
                    value=", ".join(ns_list),
                    confidence=0.9,
                    metadata={"registrar": registrar, "statuses": statuses},
                )
            )
    except Exception as exc:
        print(f"[!] RDAP error for {dom}: {exc}", file=sys.stderr)
    return findings


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS http_cache (
            url_key TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            body BLOB NOT NULL,
            fetched_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS persons (
            person_key TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            role TEXT,
            company TEXT,
            location TEXT,
            profile_url TEXT,
            source TEXT,
            snapshot_hash TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS candidates (
            person_key TEXT NOT NULL,
            value TEXT NOT NULL,
            template TEXT NOT NULL,
            confidence REAL NOT NULL,
            PRIMARY KEY (person_key, value)
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_key TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            category TEXT NOT NULL,
            target TEXT NOT NULL,
            value TEXT NOT NULL,
            confidence REAL NOT NULL,
            metadata_json TEXT NOT NULL,
            seen_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            company TEXT,
            domain TEXT,
            persons_count INTEGER NOT NULL,
            candidates_count INTEGER NOT NULL,
            findings_count INTEGER NOT NULL,
            new_persons INTEGER NOT NULL,
            changed_persons INTEGER NOT NULL,
            new_findings INTEGER NOT NULL
        );
        """
    )
    conn.commit()
    return conn


def save_results_to_db(
    conn: sqlite3.Connection,
    people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]],
    findings: list[SourceFinding],
    company: str = "",
    domain: str = "",
) -> dict[str, int]:
    now = utc_now_iso()
    new_persons = 0
    changed_persons = 0
    new_findings = 0

    for rec, cands in people_candidates:
        prev = conn.execute(
            "SELECT snapshot_hash FROM persons WHERE person_key = ?",
            (rec.person_key,),
        ).fetchone()
        if prev is None:
            new_persons += 1
        elif str(prev[0]) != rec.snapshot_hash:
            changed_persons += 1

        conn.execute(
            """
            INSERT INTO persons (person_key, full_name, role, company, location, profile_url, source, snapshot_hash, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(person_key) DO UPDATE SET
                role = excluded.role,
                company = excluded.company,
                location = excluded.location,
                profile_url = excluded.profile_url,
                snapshot_hash = excluded.snapshot_hash,
                updated_at = excluded.updated_at
            """,
            (
                rec.person_key,
                rec.full_name,
                rec.role,
                rec.company,
                rec.location,
                rec.profile_url,
                rec.source,
                rec.snapshot_hash,
                now,
            ),
        )
        for c in cands:
            conn.execute(
                """
                INSERT INTO candidates (person_key, value, template, confidence)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(person_key, value) DO UPDATE SET
                    template = excluded.template,
                    confidence = excluded.confidence
                """,
                (rec.person_key, c.value, c.template, c.confidence),
            )

    for f in findings:
        prev_f = conn.execute(
            "SELECT finding_key FROM findings WHERE finding_key = ?",
            (f.finding_key,),
        ).fetchone()
        if prev_f is None:
            new_findings += 1

        conn.execute(
            """
            INSERT INTO findings (finding_key, source, category, target, value, confidence, metadata_json, seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_key) DO UPDATE SET
                confidence = excluded.confidence,
                metadata_json = excluded.metadata_json,
                seen_at = excluded.seen_at
            """,
            (
                f.finding_key,
                f.source,
                f.category,
                f.target,
                f.value,
                f.confidence,
                json.dumps(f.metadata, ensure_ascii=False),
                now,
            ),
        )

    candidates_total = sum(len(c) for _, c in people_candidates)
    conn.execute(
        """
        INSERT INTO audit_runs (
            started_at, company, domain, persons_count, candidates_count, findings_count,
            new_persons, changed_persons, new_findings
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            company,
            domain,
            len(people_candidates),
            candidates_total,
            len(findings),
            new_persons,
            changed_persons,
            new_findings,
        ),
    )
    conn.commit()
    return {
        "new_persons": new_persons,
        "changed_persons": changed_persons,
        "new_findings": new_findings,
    }


def export_json(
    out_path: Path,
    people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]],
    findings: list[SourceFinding],
    inferred_template: str | None = None,
) -> None:
    payload = {
        "generated_at": utc_now_iso(),
        "inferred_template": inferred_template,
        "stats": {
            "persons": len(people_candidates),
            "candidates": sum(len(c) for _, c in people_candidates),
            "findings": len(findings),
            "findings_by_source": dict(Counter(f.source for f in findings)),
        },
        "persons": [
            {
                "person_key": rec.person_key,
                "full_name": rec.full_name,
                "role": rec.role,
                "company": rec.company,
                "location": rec.location,
                "profile_url": rec.profile_url,
                "candidates": [
                    {"value": c.value, "template": c.template, "confidence": c.confidence}
                    for c in cands
                ],
            }
            for rec, cands in people_candidates
        ],
        "findings": [
            {
                "finding_key": f.finding_key,
                "source": f.source,
                "category": f.category,
                "target": f.target,
                "value": f.value,
                "confidence": f.confidence,
                "metadata": f.metadata,
            }
            for f in findings
        ],
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def export_csv(out_path: Path, people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]]) -> None:
    with out_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["full_name", "role", "company", "location", "candidate", "template", "confidence", "profile_url"])
        for rec, cands in people_candidates:
            for c in cands:
                writer.writerow([rec.full_name, rec.role, rec.company, rec.location, c.value, c.template, c.confidence, rec.profile_url])


def export_emails_txt(out_path: Path, people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]]) -> None:
    unique_vals = sorted({c.value for _, cands in people_candidates for c in cands})
    out_path.write_text("\n".join(unique_vals) + ("\n" if unique_vals else ""), encoding="utf-8")


def export_markdown(
    out_path: Path,
    company: str,
    domain: str,
    people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]],
    findings: list[SourceFinding],
    inferred_template: str | None = None,
) -> None:
    lines: list[str] = [
        f"# OSINT Report: {domain or company or 'target'}",
        "",
        f"- Generated: `{utc_now_iso()}`",
        f"- Company: `{company or '-'}`",
        f"- Domain: `{domain or '-'}`",
        f"- Inferred email template: `{inferred_template or 'n/a'}`",
        f"- Persons: `{len(people_candidates)}` | Candidates: `{sum(len(c) for _, c in people_candidates)}` | Findings: `{len(findings)}`",
        "",
        "## Findings by Source",
        "",
    ]
    by_source: dict[str, list[SourceFinding]] = {}
    for f in findings:
        by_source.setdefault(f.source, []).append(f)

    for src, items in sorted(by_source.items()):
        lines.append(f"### {src} ({len(items)})")
        lines.append("")
        for item in items[:30]:
            lines.append(f"- **[{item.category}]** `{item.target}` -> `{item.value}` (conf: {item.confidence})")
        lines.append("")

    if people_candidates:
        lines.append("## Top Candidates")
        lines.append("")
        for rec, cands in people_candidates[:50]:
            top = ", ".join(f"`{c.value}` ({c.confidence})" for c in cands[:3])
            lines.append(f"- **{rec.full_name}** ({rec.role or 'n/a'}): {top}")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="li-forge",
        description="OSINT-пайплайн для профилей (LinkedIn/CSV/JSON): email/handle, SPF/DMARC/MX, RDAP, crt.sh, дорки и SQLite-аудит.",
    )
    parser.add_argument("-i", "--input", type=Path, help="Входной файл (.csv, .json, .jsonl) с сотрудниками")
    parser.add_argument("-c", "--company", default="", help="Название компании по умолчанию")
    parser.add_argument("-d", "--domain", default="", help="Целевой домен (например, example.com)")
    parser.add_argument("--templates", default=",".join(DEFAULT_TEMPLATES), help="Шаблоны логинов/email через запятую")
    parser.add_argument("--sources", default=",".join(DEFAULT_SOURCES), help="Источники: dorks,doh,crtsh,rdap,github")
    parser.add_argument("--role-filter", default=None, help="Regex-фильтр по должности")
    parser.add_argument("--exclude", default=None, help="Regex для исключения записей")
    parser.add_argument("--min-confidence", type=float, default=0.0, help="Минимальный порог confidence для кандидатов")
    parser.add_argument("--limit-crtsh", type=int, default=50, help="Максимум поддоменов из crt.sh")
    parser.add_argument("--db", type=Path, default=Path("li_forge.sqlite3"), help="Путь к SQLite базе для аудита и кэша")
    parser.add_argument("--cache-ttl", type=int, default=86400, help="TTL кэша HTTP-запросов в секундах (0 — выключить)")
    parser.add_argument("--no-cache", action="store_true", help="Отключить чтение/запись кэша HTTP")
    parser.add_argument("--audit-diff", action="store_true", help="Показать последние запуски из audit_runs и выйти")
    parser.add_argument("--dry-run", action="store_true", help="Проверить входные данные и шаблоны без записи в БД/экспорта")
        parser.add_argument("--out-json", type=Path, default=None, help="Сохранить полный отчёт в JSON")
    parser.add_argument("--out-csv", type=Path, default=None, help="Сохранить список email/хэндлов в CSV")
    parser.add_argument("--out-md", type=Path, default=None, help="Сохранить отчёт в Markdown")
    parser.add_argument("--out-emails", type=Path, default=None, help="Сохранить уникальных кандидатов построчно в TXT")
    parser.add_argument("--no-banner", action="store_true", help="Не показывать баннер")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    print_banner(no_banner=args.no_banner)

    conn = init_db(args.db)
    if args.audit_diff:
        rows = conn.execute(
            """
            SELECT run_id, started_at, company, domain, persons_count, candidates_count,
                   findings_count, new_persons, changed_persons, new_findings
            FROM audit_runs ORDER BY run_id DESC LIMIT 10
            """
        ).fetchall()
        for r in rows:
            print(
                f"#{r[0]} | {r[1]} | {r[2] or '-'} / {r[3] or '-'} | "
                f"persons={r[4]} (+{r[7]} / ~{r[8]}) | cands={r[5]} | findings={r[6]} (+{r[9]})"
            )
        conn.close()
        return 0

    if not args.input and not args.company and not args.domain:
        print("[!] Укажите хотя бы --input, --company или --domain", file=sys.stderr)
        conn.close()
        return 2

    templates = [t.strip() for t in args.templates.split(",") if t.strip()]
    sources = {s.strip().lower() for s in args.sources.split(",") if s.strip()}
    cache_enabled = (not args.no_cache) and args.cache_ttl > 0
    fetcher = CachedHttpFetcher(conn=conn, ttl_seconds=args.cache_ttl, enabled=cache_enabled)

    people_candidates: list[tuple[PersonRecord, list[CandidateHandle]]] = []
    inferred_template: str | None = None
    if args.input:
        records = load_records(args.input, default_company=args.company)
        records = filter_records(records, role_pattern=args.role_filter, exclude_pattern=args.exclude)
        inferred_template = infer_dominant_template(records)
        for rec in records:
            parsed = split_name(rec.full_name)
            if not parsed:
                continue
            cands = build_candidates(
                parsed,
                templates,
                domain=args.domain or None,
                preferred_template=inferred_template,
                min_confidence=args.min_confidence,
            )
            people_candidates.append((rec, cands))

    findings: list[SourceFinding] = []
    if "dorks" in sources:
        findings.extend(build_search_dorks(args.company, args.domain or None))
    if "github" in sources:
        findings.extend(build_github_dorks(args.company, args.domain or None))
    if "doh" in sources and args.domain:
        findings.extend(collect_doh_findings(args.domain, fetcher))
    if "crtsh" in sources and args.domain:
        findings.extend(collect_crtsh_findings(args.domain, fetcher, limit=args.limit_crtsh))
    if "rdap" in sources and args.domain:
        findings.extend(collect_rdap_findings(args.domain, fetcher))

    if args.dry_run:
        print(
            f"[DRY-RUN] Персон: {len(people_candidates)} | "
            f"Кандидатов: {sum(len(c) for _, c in people_candidates)} | "
            f"Находок: {len(findings)} | Шаблон: {inferred_template or 'n/a'}"
        )
        conn.close()
        return 0

    diff_stats = save_results_to_db(
        conn,
        people_candidates,
        findings,
        company=args.company,
        domain=args.domain,
    )

    if args.out_json:
        export_json(args.out_json, people_candidates, findings, inferred_template=inferred_template)
    if args.out_csv:
        export_csv(args.out_csv, people_candidates)
    if args.out_md:
        export_markdown(
            args.out_md,
            company=args.company,
            domain=args.domain,
            people_candidates=people_candidates,
            findings=findings,
            inferred_template=inferred_template,
        )
    if args.out_emails:
        export_emails_txt(args.out_emails, people_candidates)

    print(
        f"[+] Готово | Персон: {len(people_candidates)} (+{diff_stats['new_persons']} / ~{diff_stats['changed_persons']}) | "
        f"Кандидатов: {sum(len(c) for _, c in people_candidates)} | "
        f"Находок: {len(findings)} (+{diff_stats['new_findings']}) | "
        f"Cache hits/misses: {fetcher.hits}/{fetcher.misses} | БД: {args.db}"
    )
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
 
