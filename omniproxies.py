#!/usr/bin/env python3
"""
OmniProxies (headless) — одноразовый прогон для GitHub Actions.

Скачивает публичные подписки (VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC),
парсит, резолвит хосты, пробивает TCP/TLS, проверяет реальную доступность через sing-box,
определяет страну выхода, размечает по белым спискам РФ и раскладывает результат по файлам:

    all.txt              все живые конфиги одним файлом
    all.b64.txt          то же в base64
    servers.json         полные метаданные
    index.json           сводка (страны/протоколы/теги/источники)
    README.md            человекочитаемая сводка
    by-country/<CC>.txt  по стране выхода (после sing-box)
    by-proto/<proto>.txt по протоколу
    by-kind/<kind>.txt   по протоколу + транспорту + security
    by-tag/<tag>.txt     ru-gov-sni, ru-whitelist-sni, ru-whitelist-cidr, ru-whitelist-ip
    by-cidr/<cidr>.txt   по конкретной подсети из белого списка РФ
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import aiohttp

ROOT = os.path.dirname(os.path.abspath(__file__))


# ═══════════════════════════════════════════════════════════════════════
# LOGGING
# ═══════════════════════════════════════════════════════════════════════

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
log = logging.getLogger("omniproxies")
for _noisy in ("aiohttp", "urllib3"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)


# ═══════════════════════════════════════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════════════════════════════════════

OUT_DIR            = os.getenv("OUT_DIR", os.path.join(ROOT, "dist"))
STATE_DIR          = os.getenv("STATE_DIR", os.path.join(ROOT, "state"))
SOURCES_FILE       = os.getenv("SOURCES_FILE", os.path.join(ROOT, "sources.txt"))
WHITELIST_SOURCES_FILE = os.getenv(
    "WHITELIST_SOURCES_FILE", os.path.join(ROOT, "sources-whitelist.txt")
)
GOV_SNI_FILE       = os.getenv("GOV_SNI_FILE", os.path.join(ROOT, "data", "ru-gov-sni.txt"))

WHITELIST_CIDR_URL = os.getenv(
    "WHITELIST_CIDR_URL",
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/cidrwhitelist.txt",
)
WHITELIST_IP_URL   = os.getenv(
    "WHITELIST_IP_URL",
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/ipwhitelist.txt",
)
WHITELIST_SNI_URL  = os.getenv(
    "WHITELIST_SNI_URL",
    "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt",
)

FETCH_TIMEOUT      = float(os.getenv("FETCH_TIMEOUT", "25.0"))
FETCH_RETRIES      = int(os.getenv("FETCH_RETRIES", "2"))
FETCH_CONCURRENCY  = int(os.getenv("FETCH_CONCURRENCY", "16"))

DNS_TIMEOUT        = float(os.getenv("DNS_TIMEOUT", "5.0"))
DNS_CONCURRENCY    = int(os.getenv("DNS_CONCURRENCY", "96"))

TCP_TIMEOUT        = float(os.getenv("TCP_TIMEOUT", "3.5"))
TCP_CONCURRENCY    = int(os.getenv("TCP_CONCURRENCY", "400"))
PROBE_ATTEMPTS     = int(os.getenv("PROBE_ATTEMPTS", "3"))
PROBE_MIN_OK       = int(os.getenv("PROBE_MIN_OK", "2"))
JITTER_MAX_MS      = int(os.getenv("JITTER_MAX_MS", "1200"))

GEO_TTL_DAYS       = int(os.getenv("GEO_TTL_DAYS", "30"))
GEO_BATCH_SIZE     = int(os.getenv("GEO_BATCH_SIZE", "100"))
GEO_BATCH_DELAY    = float(os.getenv("GEO_BATCH_DELAY", "4.2"))

SINGBOX_CONCURRENCY   = int(os.getenv("SINGBOX_CONCURRENCY", "48"))
SINGBOX_TIMEOUT       = float(os.getenv("SINGBOX_TIMEOUT", "3.0"))
SINGBOX_FAIL_THRESHOLD = int(os.getenv("SINGBOX_FAIL_THRESHOLD", "1"))
SINGBOX_BUDGET_MIN    = int(os.getenv("SINGBOX_BUDGET_MIN", "40"))
SINGBOX_BIN_ENV       = os.getenv("SINGBOX_BIN", "").strip()

MAX_LINKS          = int(os.getenv("MAX_LINKS", "0"))
MAX_ENDPOINTS      = int(os.getenv("MAX_ENDPOINTS", "2500"))

PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")

COUNTRY_NAMES = {
    "RU": "Россия", "DE": "Германия", "NL": "Нидерланды", "US": "США",
    "FR": "Франция", "GB": "Великобритания", "FI": "Финляндия",
    "SE": "Швеция", "PL": "Польша", "TR": "Турция", "KZ": "Казахстан",
    "UA": "Украина", "BY": "Беларусь", "JP": "Япония", "SG": "Сингапур",
    "HK": "Гонконг", "CA": "Канада", "AU": "Австралия", "CH": "Швейцария",
    "AT": "Австрия", "CZ": "Чехия", "RO": "Румыния", "BG": "Болгария",
    "LT": "Литва", "LV": "Латвия", "EE": "Эстония", "MD": "Молдова",
    "GE": "Грузия", "AM": "Армения", "AZ": "Азербайджан", "UZ": "Узбекистан",
    "KG": "Кыргызстан", "TJ": "Таджикистан", "TM": "Туркменистан",
    "IT": "Италия", "ES": "Испания", "PT": "Португалия", "BE": "Бельгия",
    "DK": "Дания", "NO": "Норвегия", "IE": "Ирландия", "GR": "Греция",
    "IL": "Израиль", "AE": "ОАЭ", "IN": "Индия", "KR": "Корея",
    "TW": "Тайвань", "TH": "Таиланд", "VN": "Вьетнам", "MY": "Малайзия",
    "ID": "Индонезия", "BR": "Бразилия", "AR": "Аргентина", "MX": "Мексика",
    "ZA": "ЮАР", "EG": "Египет", "SA": "Саудовская Аравия", "IR": "Иран",
    "??": "Неизвестно",
}

DEFAULT_GOV_SNI = {
    "gov.ru", "gosuslugi.ru", "mos.ru", "mosreg.ru", "kremlin.ru",
    "government.ru", "council.gov.ru", "duma.gov.ru", "cbr.ru",
    "nalog.gov.ru", "nalog.ru", "pfr.gov.ru", "sfr.gov.ru",
    "fssp.gov.ru", "mchs.gov.ru", "mvd.ru", "xn--b1aew.xn--p1ai",
    "rosguard.gov.ru", "minzdrav.gov.ru", "minfin.gov.ru",
    "mintrud.gov.ru", "minobrnauki.gov.ru", "minpromtorg.gov.ru",
    "minstroyrf.gov.ru", "zakupki.gov.ru", "russia.gov.ru",
    "rkn.gov.ru", "rostransnadzor.gov.ru", "culture.gov.ru",
    "edu.gov.ru", "mintrans.gov.ru", "minenergo.gov.ru",
    "minvostokrazvitiya.gov.ru", "gibdd.ru", "gosuslugi.gov.ru",
}


def country_flag(code: str) -> str:
    if not code or len(code) != 2 or code == "??":
        return "🏳️"
    try:
        return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code.upper())
    except Exception:
        return "🏳️"


def update_remark(link: str, country_code: str, latency_ms, jitter_ms=0) -> str:
    base = link.split("#", 1)[0]
    flag = country_flag(country_code)
    name = COUNTRY_NAMES.get((country_code or "??").upper(), (country_code or "??").upper())
    if latency_ms is None:
        tag = f"{flag} {name} ?ms"
    else:
        tag = f"{flag} {name} {latency_ms}ms"
    if jitter_ms and jitter_ms > 150:
        tag += f" ±{jitter_ms}"
    return f"{base}#{tag}"


def link_hash(link: str) -> str:
    return hashlib.sha256(link.encode("utf-8", errors="ignore")).hexdigest()[:16]


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, path)


# ═══════════════════════════════════════════════════════════════════════
# GEO CACHE + LOOKUP
# ═══════════════════════════════════════════════════════════════════════

GEO_CACHE_FILE = os.path.join(STATE_DIR, "geo_cache.json")
_geo_cache = {}
_geo_dirty = False


def load_geo_cache():
    global _geo_cache
    raw = load_json(GEO_CACHE_FILE, {})
    if isinstance(raw, dict):
        for ip, v in raw.items():
            _geo_cache[ip] = v if isinstance(v, dict) else {"cc": v, "ts": 0}
    log.info(f"geo cache loaded: {len(_geo_cache)} entries")


def save_geo_cache():
    if _geo_dirty:
        save_json(GEO_CACHE_FILE, _geo_cache)


def _geo_fresh(entry):
    return (
        isinstance(entry, dict)
        and entry.get("ts")
        and (time.time() - entry["ts"]) < GEO_TTL_DAYS * 86400
    )


async def geo_lookup(ips):
    global _geo_dirty
    result, unknown = {}, []
    for ip in ips:
        e = _geo_cache.get(ip)
        if _geo_fresh(e):
            result[ip] = e["cc"]
        else:
            unknown.append(ip)
    unknown = list(dict.fromkeys(unknown))
    if not unknown:
        return result

    log.info(f"geo: ip-api lookup for {len(unknown)} ips")
    async with aiohttp.ClientSession() as session:
        for i in range(0, len(unknown), GEO_BATCH_SIZE):
            chunk = unknown[i:i + GEO_BATCH_SIZE]
            payload = [{"query": ip, "fields": "status,countryCode,query"} for ip in chunk]
            data = None
            for attempt in range(2):
                try:
                    async with session.post(
                        "http://ip-api.com/batch", json=payload,
                        timeout=aiohttp.ClientTimeout(total=25),
                    ) as r:
                        data = await r.json()
                    break
                except Exception as e:
                    log.warning(f"geo batch failed (attempt {attempt + 1}): {e}")
                    await asyncio.sleep(2)
            if isinstance(data, list):
                now = time.time()
                for it in data:
                    q = it.get("query")
                    if not q:
                        continue
                    cc = (it.get("countryCode") or "??").upper() if it.get("status") == "success" else "??"
                    _geo_cache[q] = {"cc": cc, "ts": now}
                    result[q] = cc
                    _geo_dirty = True
            if i + GEO_BATCH_SIZE < len(unknown):
                await asyncio.sleep(GEO_BATCH_DELAY)

    for ip in ips:
        result.setdefault(ip, "??")
    save_geo_cache()
    return result


# ═══════════════════════════════════════════════════════════════════════
# SOURCES / FETCH
# ═══════════════════════════════════════════════════════════════════════

def _read_url_file(path):
    lines = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if line and not line.startswith("#"):
                    lines.append(line)
    return lines


def load_sources():
    general = _read_url_file(SOURCES_FILE)
    whitelist = _read_url_file(WHITELIST_SOURCES_FILE)
    extra = [x.strip() for x in os.getenv("EXTRA_SOURCES", "").split() if x.strip()]
    sources = list(dict.fromkeys(general + whitelist + extra))
    return sources, set(whitelist)


def extract_links(text: str) -> set:
    if not text:
        return set()
    links = set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(PROTOCOLS):
            links.add(line)
    if len(links) < 3:
        compact = re.sub(r"\s+", "", text)
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        if decoded:
            for line in decoded.splitlines():
                line = line.strip()
                if line.startswith(PROTOCOLS):
                    links.add(line)
    return links


async def _fetch_one(session, url, sem):
    async with sem:
        for attempt in range(FETCH_RETRIES + 1):
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=FETCH_TIMEOUT)) as r:
                    if r.status == 200:
                        return await r.text(errors="ignore")
                    log.debug(f"fetch {url}: HTTP {r.status}")
                    if r.status in (403, 404, 410):
                        return ""
            except Exception as e:
                log.debug(f"fetch {url}: {e}")
            if attempt < FETCH_RETRIES:
                await asyncio.sleep(1 + attempt)
        return ""


async def fetch_all(sources):
    sem = asyncio.Semaphore(FETCH_CONCURRENCY)
    async with aiohttp.ClientSession(
        headers={"User-Agent": "OmniProxies/2.0"},
        connector=aiohttp.TCPConnector(limit=32, ttl_dns_cache=300),
    ) as session:
        results = await asyncio.gather(*(_fetch_one(session, u, sem) for u in sources))

    links = set()
    stats = []
    per_source = {}
    for url, text in zip(sources, results):
        found = extract_links(text)
        per_source[url] = found
        links.update(found)
        stats.append({"url": url, "ok": bool(text), "bytes": len(text or ""), "links": len(found)})
        status = "ok" if text else "fail"
        log.info(f"source {status}: {len(found)} links  {url}")
    return links, stats, per_source


# ═══════════════════════════════════════════════════════════════════════
# PARSING
# ═══════════════════════════════════════════════════════════════════════

def _b64(s: str) -> str:
    s = s.strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def parse_link(link: str):
    link = link.strip()
    if not link:
        return None
    try:
        if link.startswith("vless://"):
            u = urlparse(link)
            if not (u.hostname and u.port):
                return None
            q = parse_qs(u.query)
            sec = (q.get("security", [""])[0] or "").lower()
            if sec not in ("tls", "reality"):
                return None
            return {
                "proto": "vless",
                "host": u.hostname,
                "port": int(u.port),
                "uuid": u.username or "",
                "sni": q.get("sni", [""])[0],
                "security": sec,
                "type": (q.get("type", [""])[0] or "").lower(),
                "flow": q.get("flow", [""])[0],
                "pbk": q.get("pbk", [""])[0],
                "sid": q.get("sid", [""])[0],
                "fp": q.get("fp", [""])[0] or "chrome",
            }

        if link.startswith("trojan://"):
            u = urlparse(link)
            if not (u.hostname and u.port):
                return None
            q = parse_qs(u.query)
            return {
                "proto": "trojan",
                "host": u.hostname,
                "port": int(u.port),
                "uuid": u.username or "",
                "sni": q.get("sni", [""])[0],
                "type": (q.get("type", [""])[0] or "").lower(),
                "security": "tls",
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": q.get("fp", [""])[0] or "chrome",
            }

        if link.startswith("vmess://"):
            body = link[len("vmess://"):].split("#", 1)[0]
            raw = _b64(body)
            if not raw:
                return None
            cfg = json.loads(raw)
            host, port = cfg.get("add"), cfg.get("port")
            if not host or not port:
                return None
            return {
                "proto": "vmess",
                "host": str(host),
                "port": int(port),
                "uuid": cfg.get("id", ""),
                "sni": cfg.get("sni", "") or cfg.get("host", ""),
                "type": (cfg.get("net", "") or "").lower(),
                "security": (cfg.get("tls", "") or "").lower(),
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": "chrome",
            }

        if link.startswith(("hysteria2://", "hy2://")):
            rest = link.split("://", 1)[1]
            u = urlparse("hysteria2://" + rest)
            if not (u.hostname and u.port):
                return None
            return {
                "proto": "hysteria2",
                "host": u.hostname,
                "port": int(u.port),
                "uuid": u.username or "",
                "sni": parse_qs(u.query).get("sni", [""])[0],
                "type": "",
                "security": "tls",
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": "chrome",
            }

        if link.startswith("tuic://"):
            u = urlparse(link)
            if not (u.hostname and u.port):
                return None
            return {
                "proto": "tuic",
                "host": u.hostname,
                "port": int(u.port),
                "uuid": u.username or "",
                "sni": parse_qs(u.query).get("sni", [""])[0],
                "type": "",
                "security": "tls",
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": "chrome",
            }

        if link.startswith("ss://"):
            body = link[len("ss://"):].split("#", 1)[0].split("?", 1)[0]
            if "@" in body:
                mp, hp = body.rsplit("@", 1)
                if ":" not in mp:
                    dec = _b64(mp)
                    if dec:
                        mp = dec
                if ":" not in hp:
                    return None
                host, port = hp.rsplit(":", 1)
                return {
                    "proto": "ss",
                    "host": host.strip("[]"),
                    "port": int(port),
                    "uuid": mp,
                    "sni": "",
                    "type": "",
                    "security": "",
                    "flow": "",
                    "pbk": "",
                    "sid": "",
                    "fp": "",
                }
            dec = _b64(body)
            if not dec or "@" not in dec:
                return None
            mp, hp = dec.rsplit("@", 1)
            if ":" not in hp:
                return None
            host, port = hp.rsplit(":", 1)
            return {
                "proto": "ss",
                "host": host.strip("[]"),
                "port": int(port),
                "uuid": mp,
                "sni": "",
                "type": "",
                "security": "",
                "flow": "",
                "pbk": "",
                "sid": "",
                "fp": "",
            }
    except Exception:
        return None
    return None


def endpoint_key(p):
    return (
        p["proto"],
        (p.get("host") or "").lower(),
        p["port"],
        (p.get("uuid") or "").lower(),
        (p.get("sni") or "").lower(),
        (p.get("type") or "").lower(),
        (p.get("security") or "").lower(),
        (p.get("flow") or "").lower(),
    )


def parse_all(links):
    parsed, seen_links, seen_ep = [], set(), set()
    for link in sorted(links):
        h = link_hash(link)
        if h in seen_links:
            continue
        seen_links.add(h)
        p = parse_link(link)
        if not p:
            continue
        k = endpoint_key(p)
        if k in seen_ep:
            continue
        seen_ep.add(k)
        p["link"] = link
        p["hash"] = h
        parsed.append(p)
    return parsed


# ═══════════════════════════════════════════════════════════════════════
# DNS
# ═══════════════════════════════════════════════════════════════════════

def _is_ip(s):
    try:
        socket.inet_aton(s)
        return True
    except OSError:
        return False


async def resolve_hosts(hosts):
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(DNS_CONCURRENCY)

    async def one(h):
        if _is_ip(h):
            return h
        async with sem:
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(h, None, family=socket.AF_INET), timeout=DNS_TIMEOUT)
                return infos[0][4][0] if infos else None
            except Exception:
                return None

    res = await asyncio.gather(*(one(h) for h in hosts))
    resolved = sum(1 for v in res if v)
    log.info(f"dns: resolved {resolved}/{len(hosts)} hosts")
    return dict(zip(hosts, res))


# ═══════════════════════════════════════════════════════════════════════
# PROBE (TCP / TLS)
# ═══════════════════════════════════════════════════════════════════════

def _tls_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _needs_tls(parsed):
    sec = (parsed.get("security") or "").lower()
    proto = (parsed.get("proto") or "").lower()
    if proto in ("trojan", "hysteria2", "tuic"):
        return True
    if proto == "vless" and sec in ("tls", "reality"):
        return True
    if proto == "vmess" and sec == "tls":
        return True
    return False


async def _probe_tcp(ip, port, timeout, attempts):
    lats = []
    for _ in range(attempts):
        t0 = time.perf_counter()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
            lats.append((time.perf_counter() - t0) * 1000)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
        except Exception:
            pass
    return lats


async def _probe_tls(ip, port, sni, timeout, attempts):
    ctx = _tls_ctx()
    lats = []
    for _ in range(attempts):
        t0 = time.perf_counter()
        try:
            _, w = await asyncio.wait_for(
                asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni, ssl_handshake_timeout=timeout),
                timeout=timeout + 1.0,
            )
            lats.append((time.perf_counter() - t0) * 1000)
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass
        except Exception:
            pass
    return lats


async def probe_server(parsed, ip, timeout=TCP_TIMEOUT, attempts=PROBE_ATTEMPTS):
    port = parsed["port"]
    if _needs_tls(parsed):
        sni = parsed.get("sni") or parsed.get("host")
        if not sni:
            return None
        lats = await _probe_tls(ip, port, sni, timeout, attempts)
    else:
        lats = await _probe_tcp(ip, port, timeout, attempts)

    if len(lats) < PROBE_MIN_OK:
        return None

    median = statistics.median(lats)
    jitter = statistics.stdev(lats) if len(lats) > 1 else 0.0
    if jitter > JITTER_MAX_MS:
        return None

    return {
        "latency_ms": round(median),
        "jitter_ms": round(jitter),
        "success_rate": round(len(lats) / attempts, 2),
    }


async def probe_all(parsed, ip_map):
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    total = len(parsed)
    done = 0
    alive = 0

    async def one(c):
        nonlocal done, alive
        async with sem:
            ip = ip_map.get(c["host"])
            result = None
            if ip:
                r = await probe_server(c, ip)
                if r:
                    c["ip"] = ip
                    c.update(r)
                    result = c
            done += 1
            if result:
                alive += 1
            if done % 500 == 0 or done == total:
                log.info(f"probe: {done}/{total}, alive={alive}")
            return result

    res = await asyncio.gather(*(one(c) for c in parsed))
    return [c for c in res if c]


# ═══════════════════════════════════════════════════════════════════════
# SING-BOX: install
# ═══════════════════════════════════════════════════════════════════════

def _detect_platform():
    if os.environ.get("TERMUX_VERSION") or "com.termux" in os.environ.get("PREFIX", ""):
        return "termux"
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    if system == "darwin":
        machine = platform.machine().lower()
        return "darwin-arm64" if machine == "arm64" else "darwin-amd64"
    machine = platform.machine().lower()
    if machine in ("aarch64", "arm64"):
        return "linux-arm64"
    return "linux-amd64"


def _download(url, dst, timeout=180):
    req = urllib.request.Request(url, headers={"User-Agent": "OmniProxies/2.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dst, "wb") as f:
        shutil.copyfileobj(r, f)


def ensure_singbox():
    if SINGBOX_BIN_ENV and os.path.exists(SINGBOX_BIN_ENV):
        log.info(f"sing-box: {SINGBOX_BIN_ENV}")
        return SINGBOX_BIN_ENV

    path = shutil.which("sing-box")
    if path:
        log.info(f"sing-box found in PATH: {path}")
        return path

    exe_name = "sing-box.exe" if platform.system().lower() == "windows" else "sing-box"
    local = os.path.join(ROOT, "bin", exe_name)
    if os.path.exists(local):
        log.info(f"sing-box found in bin/: {local}")
        return local

    os.makedirs(os.path.dirname(local), exist_ok=True)
    plat = _detect_platform()
    log.info(f"sing-box: installing for {plat}…")

    api = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
    headers = {"User-Agent": "OmniProxies/2.0", "Accept": "application/vnd.github+json"}
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        release = json.loads(r.read().decode())
    assets = release.get("assets", [])

    suffix = {
        "windows": "windows-amd64.zip",
        "darwin-arm64": "darwin-arm64.tar.gz",
        "darwin-amd64": "darwin-amd64.tar.gz",
        "linux-arm64": "linux-arm64.tar.gz",
    }.get(plat, "linux-amd64.tar.gz")

    asset = next((a for a in assets if a["name"].endswith(suffix)), None)
    if not asset:
        raise RuntimeError(f"sing-box: release asset not found for {plat} ({suffix})")

    tmp = tempfile.mkdtemp()
    try:
        archive = os.path.join(tmp, asset["name"])
        log.info(f"sing-box: downloading {asset['name']}…")
        _download(asset["browser_download_url"], archive)
        if archive.endswith(".zip"):
            with zipfile.ZipFile(archive) as z:
                z.extractall(tmp)
        else:
            with tarfile.open(archive) as t:
                t.extractall(tmp)
        for root, _, files in os.walk(tmp):
            for name in files:
                if name in ("sing-box", "sing-box.exe"):
                    src = os.path.join(root, name)
                    shutil.copy2(src, local)
                    try:
                        os.chmod(local, 0o755)
                    except Exception:
                        pass
                    log.info(f"sing-box: installed to {local}")
                    return local
        raise RuntimeError("sing-box: binary not found in archive")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ═══════════════════════════════════════════════════════════════════════
# SING-BOX: config + check
# ═══════════════════════════════════════════════════════════════════════

def build_singbox_config(parsed, socks_port):
    proto = parsed["proto"]
    outbound = {"tag": "proxy"}

    if proto == "vless":
        outbound.update({
            "type": "vless",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "uuid": parsed.get("uuid", ""),
        })
        if parsed.get("flow"):
            outbound["flow"] = parsed["flow"]
        sec = parsed.get("security", "")
        if sec == "reality":
            outbound["tls"] = {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "utls": {"enabled": True, "fingerprint": parsed.get("fp") or "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": parsed.get("pbk", ""),
                    "short_id": parsed.get("sid", ""),
                },
            }
        elif sec == "tls":
            outbound["tls"] = {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "insecure": True,
            }

    elif proto == "trojan":
        outbound.update({
            "type": "trojan",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "password": parsed.get("uuid", ""),
            "tls": {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "insecure": True,
            },
        })

    elif proto == "vmess":
        outbound.update({
            "type": "vmess",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "uuid": parsed.get("uuid", ""),
            "security": "auto",
            "alter_id": 0,
        })
        if parsed.get("security") == "tls":
            outbound["tls"] = {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "insecure": True,
            }

    elif proto == "hysteria2":
        outbound.update({
            "type": "hysteria2",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "password": parsed.get("uuid", ""),
            "tls": {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "insecure": True,
            },
        })

    elif proto == "tuic":
        outbound.update({
            "type": "tuic",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "uuid": parsed.get("uuid", ""),
            "password": parsed.get("uuid", ""),
            "congestion_control": "bbr",
            "tls": {
                "enabled": True,
                "server_name": parsed.get("sni", ""),
                "insecure": True,
            },
        })

    elif proto == "ss":
        mp = parsed.get("uuid", "")
        if ":" in mp:
            method, password = mp.split(":", 1)
        else:
            method, password = "aes-256-gcm", mp
        outbound.update({
            "type": "shadowsocks",
            "server": parsed["host"],
            "server_port": parsed["port"],
            "method": method,
            "password": password,
        })

    else:
        return None

    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port,
        }],
        "outbounds": [
            outbound,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy"},
    }


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _test_via_socks(socks_port, timeout):
    if not shutil.which("curl"):
        return {"ok": False}
    url = "http://ip-api.com/json/?fields=status,countryCode,query"
    t0 = time.perf_counter()
    try:
        res = subprocess.run(
            ["curl", "-s", "--max-time", str(timeout), "-x", f"socks5h://127.0.0.1:{socks_port}", url],
            capture_output=True, text=True, timeout=timeout + 3,
        )
        if res.returncode != 0:
            return {"ok": False}
        latency = round((time.perf_counter() - t0) * 1000)
        try:
            data = json.loads(res.stdout)
        except Exception:
            return {"ok": False}
        if data.get("status") == "success":
            return {
                "ok": True,
                "latency_ms": latency,
                "country": (data.get("countryCode") or "??").upper(),
                "exit_ip": data.get("query") or "",
            }
        return {"ok": False}
    except Exception:
        return {"ok": False}


def check_one_singbox(singbox_bin, parsed, deadline):
    if time.time() > deadline:
        return None
    port = _free_port()
    cfg = build_singbox_config(parsed, port)
    if not cfg:
        return None

    with tempfile.TemporaryDirectory() as td:
        cfg_path = os.path.join(td, "config.json")
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)

        creationflags = 0
        if platform.system().lower() == "windows":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        proc = None
        try:
            proc = subprocess.Popen(
                [singbox_bin, "run", "-c", cfg_path, "-D", td],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            if not _wait_port(port, 1.6):
                return {"ok": False}
            res = _test_via_socks(port, SINGBOX_TIMEOUT)
            return res if res is not None else {"ok": False}
        except Exception as e:
            log.debug(f"singbox check {parsed.get('host')}:{parsed.get('port')} err: {e}")
            return {"ok": False}
        finally:
            if proc:
                try:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except Exception:
                        proc.kill()
                except Exception:
                    pass


def run_singbox_checks(servers, parsed_map):
    """Returns {hash: result} where result is ok/dead dict or None when not checked."""
    singbox_bin = ensure_singbox()
    if not singbox_bin or not servers:
        return {}

    log.info(f"singbox: checking {len(servers)} servers (concurrency={SINGBOX_CONCURRENCY})")
    t0 = time.time()
    deadline = t0 + SINGBOX_BUDGET_MIN * 60
    results = {}
    live = {"alive": 0, "dead": 0, "done": 0}
    total = len(servers)

    def task(s):
        parsed = parsed_map.get(s["hash"]) or s
        return s["hash"], check_one_singbox(singbox_bin, parsed, deadline)

    ex = ThreadPoolExecutor(max_workers=SINGBOX_CONCURRENCY)
    futures = {ex.submit(task, s): s["hash"] for s in servers}
    try:
        try:
            for fut in as_completed(futures, timeout=max(1, deadline - time.time())):
                h, res = fut.result()
                results[h] = res
                live["done"] += 1
                if res is None:
                    pass
                elif res.get("ok"):
                    live["alive"] += 1
                else:
                    live["dead"] += 1
                if live["done"] % 100 == 0 or live["done"] == total:
                    log.info(
                        f"singbox: {live['done']}/{total}, alive={live['alive']}, dead={live['dead']}"
                    )
        except FuturesTimeoutError:
            log.warning("singbox: time budget exceeded, stopping early")
            for fut in futures:
                fut.cancel()
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    log.info(
        f"singbox: done in {time.time() - t0:.1f}s: alive={live['alive']} dead={live['dead']}"
    )
    return results


# ═══════════════════════════════════════════════════════════════════════
# WHITELIST (RU mobile internet whitelist: CIDR + exact IP + SNI domains)
# ═══════════════════════════════════════════════════════════════════════

class Whitelist:
    def __init__(self):
        self.cidr_tables = defaultdict(set)   # prefixlen -> {network int >> (32 - prefixlen)}
        self.cidr_count = 0
        self.exact_ips = set()
        self.domains = set()
        self._match_cache = {}

    def add_cidrs(self, text):
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(line, strict=False)
            except ValueError:
                continue
            if net.version != 4:
                continue
            pl = net.prefixlen
            self.cidr_tables[pl].add(int(net.network_address) >> (32 - pl))
            self.cidr_count += 1

    def add_ips(self, text):
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            self.exact_ips.add(line)

    def add_domains(self, text):
        for raw in text.splitlines():
            line = raw.strip().lower()
            if not line or line.startswith("#"):
                continue
            if line.startswith("*."):
                line = line[2:]
            self.domains.add(line.rstrip("."))

    def match_cidr(self, ip):
        if ip in self._match_cache:
            return self._match_cache[ip]
        try:
            n = int(ipaddress.IPv4Address(ip))
        except Exception:
            self._match_cache[ip] = None
            return None
        result = None
        for pl in range(32, -1, -1):
            table = self.cidr_tables.get(pl)
            if table and (n >> (32 - pl)) in table:
                prefix = (n >> (32 - pl)) << (32 - pl)
                result = f"{ipaddress.IPv4Address(prefix)}/{pl}"
                break
        self._match_cache[ip] = result
        return result

    def domain_match(self, host):
        if not host:
            return False
        parts = host.split(".")
        for i in range(len(parts)):
            if ".".join(parts[i:]) in self.domains:
                return True
        return False


async def load_whitelist():
    wl = Whitelist()

    async def text(url):
        try:
            async with aiohttp.ClientSession(headers={"User-Agent": "OmniProxies/2.0"}) as s:
                async with s.get(url, timeout=aiohttp.ClientTimeout(total=90)) as r:
                    if r.status == 200:
                        return await r.text(errors="ignore")
                    log.warning(f"whitelist: HTTP {r.status} for {url}")
        except Exception as e:
            log.warning(f"whitelist fetch failed {url}: {e}")
        return ""

    cidr_txt, ip_txt, sni_txt = await asyncio.gather(
        text(WHITELIST_CIDR_URL), text(WHITELIST_IP_URL), text(WHITELIST_SNI_URL)
    )
    wl.add_cidrs(cidr_txt)
    wl.add_ips(ip_txt)
    wl.add_domains(sni_txt)
    log.info(
        f"whitelist: {wl.cidr_count} cidrs, {len(wl.exact_ips)} exact ips, {len(wl.domains)} domains"
    )
    return wl


def load_gov_suffixes():
    suffixes = set(DEFAULT_GOV_SNI)
    if os.path.exists(GOV_SNI_FILE):
        with open(GOV_SNI_FILE, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip().lower()
                if line and not line.startswith("#"):
                    suffixes.add(line.lstrip("*."))
    return suffixes


def _suffix_match(suffixes, host):
    if not host:
        return False
    host = host.lower().strip(".")
    for s in suffixes:
        if host == s or host.endswith("." + s):
            return True
    return False


# ═══════════════════════════════════════════════════════════════════════
# CLASSIFY
# ═══════════════════════════════════════════════════════════════════════

def server_kind(proto, security, transport):
    sec = (security or "").lower()
    tr = (transport or "").lower() or "tcp"
    if proto == "vless":
        return f"vless-{sec or 'none'}-{tr}"
    if proto == "vmess":
        return f"vmess-{sec or 'none'}-{tr}"
    if proto == "trojan":
        return f"trojan-{tr}"
    return proto


def classify(servers, wl, gov_suffixes):
    for s in servers:
        sni = (s.get("sni") or "").lower().strip(".")
        ip = s.get("ip") or ""
        tags = []
        if sni:
            if _suffix_match(gov_suffixes, sni):
                tags.append("ru-gov-sni")
            if wl.domain_match(sni):
                tags.append("ru-whitelist-sni")
        if ip:
            cidr = wl.match_cidr(ip)
            if cidr:
                s["whitelist_cidr"] = cidr
                tags.append("ru-whitelist-cidr")
            if ip in wl.exact_ips:
                tags.append("ru-whitelist-ip")
        if "ru-whitelist-cidr" in tags and "ru-whitelist-sni" in tags:
            tags.append("ru-whitelist-both")
        if s.get("wl_source"):
            tags.append("ru-wl-source")
        s["tags"] = tags
        s["kind"] = server_kind(s.get("proto", ""), s.get("security", ""), s.get("type", ""))
    return servers


# ═══════════════════════════════════════════════════════════════════════
# OUTPUT
# ═══════════════════════════════════════════════════════════════════════

def _slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_") or "unknown"


def _sort_key(s):
    return (
        s.get("country") == "??",
        s.get("country") or "??",
        s.get("latency_ms") if s.get("latency_ms") is not None else 10 ** 9,
    )


def _write_lines(path, links):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for link in links:
            f.write(link + "\n")


def _clean_dir(path):
    if os.path.isdir(path):
        shutil.rmtree(path)


def write_outputs(servers, index, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    servers = sorted(servers, key=_sort_key)

    # all.txt + all.b64.txt
    text = "\n".join(s["link"] for s in servers) + ("\n" if servers else "")
    with open(os.path.join(out_dir, "all.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    with open(os.path.join(out_dir, "all.b64.txt"), "w", encoding="ascii", newline="\n") as f:
        f.write(base64.b64encode(text.encode("utf-8")).decode("ascii"))

    save_json(os.path.join(out_dir, "servers.json"), servers)

    groups = {
        "by-country": defaultdict(list),
        "by-proto": defaultdict(list),
        "by-kind": defaultdict(list),
        "by-tag": defaultdict(list),
        "by-cidr": defaultdict(list),
    }

    for s in servers:
        cc = (s.get("country") or "??").upper()
        groups["by-country"][_slug(cc if cc != "??" else "unknown")].append(s["link"])
        groups["by-proto"][_slug(s.get("proto") or "unknown")].append(s["link"])
        groups["by-kind"][_slug(s.get("kind") or "unknown")].append(s["link"])
        for t in s.get("tags") or []:
            groups["by-tag"][_slug(t)].append(s["link"])
        if s.get("whitelist_cidr"):
            groups["by-cidr"][_slug(s["whitelist_cidr"].replace("/", "_"))].append(s["link"])

    files = ["all.txt", "all.b64.txt", "servers.json", "index.json", "README.md"]
    for group, buckets in groups.items():
        gdir = os.path.join(out_dir, group)
        _clean_dir(gdir)
        if not buckets:
            continue
        os.makedirs(gdir, exist_ok=True)
        for name, links in sorted(buckets.items()):
            _write_lines(os.path.join(gdir, f"{name}.txt"), links)
            files.append(f"{group}/{name}.txt")

    # summary counts
    def counts(keyfunc):
        c = defaultdict(int)
        for s in servers:
            c[keyfunc(s)] += 1
        return dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))

    by_tag = defaultdict(int)
    for s in servers:
        for t in s.get("tags") or []:
            by_tag[t] += 1

    index.update({
        "total": len(servers),
        "by_country": counts(lambda s: (s.get("country") or "??").upper()),
        "by_proto": counts(lambda s: s.get("proto") or "?"),
        "by_kind": counts(lambda s: s.get("kind") or "?"),
        "by_tag": dict(sorted(by_tag.items(), key=lambda kv: (-kv[1], kv[0]))),
    })
    save_json(os.path.join(out_dir, "index.json"), index)

    write_readme(os.path.join(out_dir, "README.md"), servers, index, out_dir)
    return files


def write_readme(path, servers, index, out_dir):
    lines = []
    lines.append("# OmniProxies — живые конфиги")
    lines.append("")
    lines.append(f"Обновлено: **{index.get('updated_at', '')}**")
    lines.append("")
    lines.append(f"Всего серверов: **{len(servers)}**")
    if index.get("median_latency_ms") is not None:
        lines.append(f"Медианный пинг: **{index['median_latency_ms']} мс**")
    lines.append("")

    def table(title, mapping, group):
        if not mapping:
            return
        lines.append(f"## {title}")
        lines.append("")
        lines.append("| | Кол-во | Файл |")
        lines.append("|---|---:|---|")
        for k, v in mapping.items():
            slug = _slug("unknown" if k == "??" else k)
            target = f"{group}/{slug}.txt"
            lines.append(f"| {k} | {v} | [{target}]({target}) |")
        lines.append("")

    table("Страны", index.get("by_country", {}), "by-country")
    table("Протоколы", index.get("by_proto", {}), "by-proto")
    table("Варианты (протокол+транспорт+security)", index.get("by_kind", {}), "by-kind")
    table("Теги", index.get("by_tag", {}), "by-tag")

    lines.append("## Что значат теги")
    lines.append("")
    lines.append("- `ru-whitelist-both` — IP сервера в CIDR белого списка РФ **и** SNI в списке доменов (самое надёжное при строгой фильтрации).")
    lines.append("- `ru-whitelist-cidr` — IP сервера в CIDR белого списка РФ.")
    lines.append("- `ru-whitelist-ip` — IP сервера в точном списке IP белого списка.")
    lines.append("- `ru-whitelist-sni` — SNI входит в список доменов белого списка.")
    lines.append("- `ru-wl-source` — конфиг из источника, заточенного под белые списки.")
    lines.append("- `ru-gov-sni` — SNI российского госсервиса.")
    lines.append("")

    wl = index.get("whitelist") or {}
    if wl:
        lines.append("## Белые списки РФ")
        lines.append("")
        lines.append(f"- CIDR-подсетей: {wl.get('cidr', 0)}")
        lines.append(f"- IP: {wl.get('ips', 0)}")
        lines.append(f"- Доменов (SNI): {wl.get('domains', 0)}")
        lines.append("")

    srcs = index.get("sources") or []
    if srcs:
        lines.append("## Источники")
        lines.append("")
        lines.append("| Статус | Ссылок | URL |")
        lines.append("|---|---:|---|")
        for s in srcs:
            st = "ok" if s.get("ok") else "fail"
            lines.append(f"| {st} | {s.get('links', 0)} | {s.get('url', '')} |")
        lines.append("")

    lines.append("## Как подключить")
    lines.append("")
    lines.append("`all.txt` / `all.b64.txt` — все живые конфиги одним списком.")
    lines.append("Отдельные группы лежат в `by-country/`, `by-proto/`, `by-kind/`, `by-tag/`, `by-cidr/`.")
    lines.append("")

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


# ═══════════════════════════════════════════════════════════════════════
# PIPELINE
# ═══════════════════════════════════════════════════════════════════════

def _build_candidates(alive, geo):
    unique = []
    for c in alive:
        cc = geo.get(c.get("ip"), "??")
        unique.append({
            "link": update_remark(c["link"], cc, c.get("latency_ms"), c.get("jitter_ms")),
            "proto": c["proto"],
            "host": c["host"],
            "port": c["port"],
            "ip": c.get("ip"),
            "country": cc,
            "entry_country": cc,
            "sni": c.get("sni", ""),
            "security": c.get("security", ""),
            "type": c.get("type", ""),
            "latency_ms": c.get("latency_ms"),
            "jitter_ms": c.get("jitter_ms"),
            "success_rate": c.get("success_rate"),
            "hash": c["hash"],
            "wl_source": bool(c.get("wl_source")),
        })
    return unique


async def run():
    t0 = time.time()
    os.makedirs(STATE_DIR, exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)
    load_geo_cache()

    sources, wl_source_urls = load_sources()
    log.info(f"sources: {len(sources)} (whitelist-specific: {len(wl_source_urls)})")

    links, source_stats, per_source = await fetch_all(sources)
    log.info(f"fetched {len(links)} unique links")

    if MAX_LINKS > 0:
        links = set(sorted(links)[:MAX_LINKS])
        log.info(f"MAX_LINKS set: capped to {len(links)}")

    wl_links = set()
    for url in wl_source_urls:
        wl_links |= per_source.get(url, set())

    parsed = parse_all(links)
    for p in parsed:
        p["wl_source"] = p["link"] in wl_links
    log.info(f"parsed {len(parsed)} unique endpoints ({sum(1 for p in parsed if p['wl_source'])} from whitelist sources)")
    if not parsed:
        log.error("no valid configs parsed — nothing to write")
        return 1

    if MAX_ENDPOINTS > 0 and len(parsed) > MAX_ENDPOINTS:
        prio = [p for p in parsed if p["wl_source"]]
        rest = sorted((p for p in parsed if not p["wl_source"]), key=lambda p: p["hash"])
        room = max(0, MAX_ENDPOINTS - len(prio))
        parsed = prio + rest[:room]
        log.info(
            f"endpoint budget {MAX_ENDPOINTS}: kept {len(parsed)} "
            f"(whitelist sources {len(prio)}, general {min(room, len(rest))})"
        )

    hosts = list({p["host"] for p in parsed})
    ip_map = await resolve_hosts(hosts)

    alive = await probe_all(parsed, ip_map)
    log.info(f"probe: alive {len(alive)}/{len(parsed)}")
    if not alive:
        log.error("nothing alive after probe — nothing to write")
        return 1

    ips = list({c["ip"] for c in alive if c.get("ip")})
    geo = await geo_lookup(ips)
    servers = _build_candidates(alive, geo)
    parsed_by_hash = {c["hash"]: c for c in alive}

    sb_results = run_singbox_checks(servers, parsed_by_hash)
    if sb_results:
        alive_after = []
        for s in servers:
            r = sb_results.get(s["hash"])
            if r is None:
                alive_after.append(s)
                continue
            if not r.get("ok"):
                continue
            if r.get("country") and r["country"] != "??":
                s["country"] = r["country"]
            if r.get("exit_ip"):
                s["exit_ip"] = r["exit_ip"]
            if r.get("latency_ms") is not None:
                s["sb_latency_ms"] = r["latency_ms"]
                s["latency_ms"] = r["latency_ms"]
            s["link"] = update_remark(s["link"], s["country"], s["latency_ms"], s.get("jitter_ms"))
            alive_after.append(s)
        servers = alive_after
        save_json(os.path.join(STATE_DIR, "singbox_cache.json"), sb_results)
    log.info(f"servers after sing-box: {len(servers)}")

    wl = await load_whitelist()
    gov_suffixes = load_gov_suffixes()
    classify(servers, wl, gov_suffixes)

    lats = [s["latency_ms"] for s in servers if s.get("latency_ms") is not None]
    now = datetime.now(timezone.utc)
    index = {
        "updated_at": now.isoformat(timespec="seconds"),
        "updated_unix": int(now.timestamp()),
        "duration_sec": round(time.time() - t0, 1),
        "median_latency_ms": round(statistics.median(lats)) if lats else None,
        "whitelist": {
            "cidr": wl.cidr_count,
            "ips": len(wl.exact_ips),
            "domains": len(wl.domains),
        },
        "sources": source_stats,
    }
    files = write_outputs(servers, index, OUT_DIR)
    save_geo_cache()

    log.info(f"done: {len(servers)} servers written to {OUT_DIR} in {time.time() - t0:.1f}s")
    log.info(f"files: {len(files)}")
    return 0


def main():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.set_default_executor(ThreadPoolExecutor(max_workers=DNS_CONCURRENCY))
    try:
        return loop.run_until_complete(run())
    finally:
        loop.close()


if __name__ == "__main__":
    sys.exit(main())
