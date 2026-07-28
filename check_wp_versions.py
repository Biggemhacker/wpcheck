#!/usr/bin/env python3
import argparse
import csv
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

import requests
from packaging.version import Version, InvalidVersion

# Config
USER_AGENT = "Mozilla/5.0 (compatible; WP-Version-Checker/1.0; +https://example.com)"
TIMEOUT = 10  # seconds
VULN_RANGES = [
    ("6.9.0", "6.9.4"),
    ("7.0.0", "7.0.1"),
]

# Patterns
META_GENERATOR_RE = re.compile(
    r'<meta\s+name=["\']generator["\']\s+content=["\']WordPress\s*([0-9]+\.[0-9]+\.[0-9]+)[^"\']*["\']',
    re.I,
)
README_VER_RE = re.compile(r"Version\s*([0-9]+\.[0-9]+\.[0-9]+)", re.I)
VERSION_PHP_RE = re.compile(r"\$wp_version\s*=\s*'([^']+)'")
HEADER_VER_RE = re.compile(r"WordPress\/?\s*([0-9]+\.[0-9]+\.[0-9]+)", re.I)


def normalize_url(u: str) -> str:
    u = u.strip()
    if not u:
        return u
    parsed = urlparse(u)
    if not parsed.scheme:
        u = "https://" + u
    return u.rstrip("/")


def fetch(session: requests.Session, url: str):
    try:
        return session.get(url, timeout=TIMEOUT, allow_redirects=True)
    except requests.RequestException:
        return None


def extract_version_from_text(text: str):
    if not text:
        return None
    # Check meta generator first (HTML)
    m = META_GENERATOR_RE.search(text)
    if m:
        return m.group(1), "meta:generator"
    # Check readme pattern
    m = README_VER_RE.search(text)
    if m:
        return m.group(1), "readme"
    # Check version.php style
    m = VERSION_PHP_RE.search(text)
    if m:
        return m.group(1), "version.php"
    return None


def extract_version_from_headers(headers):
    if not headers:
        return None
    # X-Powered-By or Server might contain WordPress in some cases
    for key in ("X-Powered-By", "Server"):
        v = headers.get(key)
        if v:
            m = HEADER_VER_RE.search(v)
            if m:
                return m.group(1), f"header:{key}"
    # Sometimes there's a 'generator' header
    v = headers.get("generator") or headers.get("X-Generator")
    if v:
        m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", v)
        if m:
            return m.group(1), "header:generator"
    return None


def parse_version_safe(vstr: str):
    try:
        return Version(vstr)
    except (InvalidVersion, TypeError):
        # sometimes version strings contain extra text like "6.9.0-alpha"
        # try to extract the first x.y.z substring
        m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", vstr or "")
        if m:
            try:
                return Version(m.group(1))
            except InvalidVersion:
                return None
        return None


def is_vulnerable_version(version_obj: Version) -> bool:
    if not version_obj:
        return False
    for low, high in VULN_RANGES:
        if Version(low) <= version_obj <= Version(high):
            return True
    return False


def detect_wp_version(session: requests.Session, base_url: str):
    """
    Attempts a sequence of non-intrusive checks to find a WordPress version string.
    Returns (version_string, source) or (None, None).
    """
    # 1) GET root HTML
    r = fetch(session, base_url + "/")
    if r and r.status_code == 200 and r.text:
        res = extract_version_from_text(r.text)
        if res:
            return res

    # 2) Inspect headers from root response
    if r:
        hdr = extract_version_from_headers(r.headers)
        if hdr:
            return hdr

    # 3) /readme.html (commonly accessible)
    r = fetch(session, urljoin(base_url + "/", "readme.html"))
    if r and r.status_code == 200 and r.text:
        m = README_VER_RE.search(r.text)
        if m:
            return m.group(1), "readme.html"

    # 4) /wp-includes/version.php (sometimes exposed)
    r = fetch(session, urljoin(base_url + "/", "wp-includes/version.php"))
    if r and r.status_code == 200 and r.text:
        m = VERSION_PHP_RE.search(r.text)
        if m:
            return m.group(1), "wp-includes/version.php"

    # 5) WP REST API root - /?rest_route=/ or /wp-json/
    r = fetch(session, urljoin(base_url + "/", "?rest_route=/"))
    if r and r.status_code == 200:
        # Check headers for generator
        hdr = extract_version_from_headers(r.headers)
        if hdr:
            return hdr
        # Some WP setups include generator in JSON body or header fields
        try:
            js = r.json()
            # Not standard to have version in body, but check any string fields for x.y.z
            txt = str(js)
            m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", txt)
            if m:
                return m.group(1), "rest-api-body"
        except Exception:
            pass

    r = fetch(session, urljoin(base_url + "/", "wp-json/"))
    if r and r.status_code == 200:
        hdr = extract_version_from_headers(r.headers)
        if hdr:
            return hdr
        try:
            js = r.json()
            txt = str(js)
            m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", txt)
            if m:
                return m.group(1), "wp-json-body"
        except Exception:
            pass

    # 6) Fallback: any header match from a HEAD request
    try:
        r = session.head(base_url + "/", timeout=TIMEOUT, allow_redirects=True)
        if r:
            hdr = extract_version_from_headers(r.headers)
            if hdr:
                return hdr
    except Exception:
        pass

    return None, None


def check_target(session: requests.Session, target: str):
    url = normalize_url(target)
    if not url:
        return {"target": target, "version": None, "vulnerable": False, "source": None, "error": "invalid url"}
    ver_str, source = detect_wp_version(session, url)
    ver_obj = parse_version_safe(ver_str) if ver_str else None
    vuln = is_vulnerable_version(ver_obj)
    return {
        "target": url,
        "version": str(ver_obj) if ver_obj else (ver_str or None),
        "vulnerable": vuln,
        "source": source,
        "error": None if (ver_str or ver_obj) else "version not found",
    }


def main():
    parser = argparse.ArgumentParser(description="Check WordPress versions for a list of sites.")
    parser.add_argument("-i", "--input", required=True, help="Input file: one URL per line")
    parser.add_argument("-o", "--output", default="results.csv", help="Output CSV filename")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Concurrency (default 10)")
    parser.add_argument("--insecure", action="store_true", help="Allow insecure HTTPS (verify=False)")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        targets = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    session.verify = not args.insecure

    results = []
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures = {ex.submit(check_target, session, t): t for t in targets}
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception as e:
                res = {"target": futures[fut], "version": None, "vulnerable": False, "source": None, "error": str(e)}
            results.append(res)
            # simple live output
            print(f"{res['target']}: version={res['version']} vulnerable={res['vulnerable']} source={res['source']} error={res['error']}")

    # Save CSV
    with open(args.output, "w", newline="", encoding="utf-8") as csvf:
        writer = csv.DictWriter(csvf, fieldnames=["target", "version", "vulnerable", "source", "error"])
        writer.writeheader()
        for r in results:
            writer.writerow(r)

    # Summary
    total = len(results)
    vuln_count = sum(1 for r in results if r["vulnerable"])
    print(f"\nDone. Checked {total} targets — {vuln_count} flagged as within target ranges. Output: {args.output}")


if __name__ == "__main__":
    main()
