#!/usr/bin/env python3
"""Acquire exact APT plan payloads from signed Ubuntu indexes; never install."""
import argparse
import concurrent.futures
import datetime as dt
import email.utils
import hashlib
import lzma
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

SUITES = ("resolute", "resolute-updates", "resolute-security", "resolute-backports")
COMPONENTS = ("main", "restricted", "universe", "multiverse")
SIGNER = b"F6ECB3762474EDA9D21B7022871920D1991BC93C"
HOSTS = ("archive.ubuntu.com", "security.ubuntu.com")
PREFIX = "file:/mnt/xyla-updates/repo/"
LINE = re.compile(r"^'([^']+)'\s+(\S+)\s+(\d+)\s+MD5Sum:([0-9a-f]{32})\s*$")
REL = re.compile(r"pool/(main|restricted|universe|multiverse)/(?:[A-Za-z0-9_+~.-]+/){2}[A-Za-z0-9_+~.-]+\.deb\Z")
MAX_TOTAL = 2 * 1024**3

def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def safe_path(path):
    if not REL.fullmatch(path) or any(x in (".", "..") for x in path.split("/")):
        raise ValueError("unexpected package path")
    return path

def read_plan(path, count):
    entries = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.startswith("'"):
            continue
        m = LINE.fullmatch(line)
        if not m or not m[1].startswith(PREFIX):
            raise ValueError("invalid plan URI entry")
        rel = safe_path(urllib.parse.unquote(m[1][len(PREFIX):], errors="strict"))
        size = int(m[3])
        if rel in entries or not 0 < size <= MAX_TOTAL:
            raise ValueError("duplicate or invalid plan entry")
        entries[rel] = (size, m[4])
    if len(entries) != count or sum(v[0] for v in entries.values()) > MAX_TOTAL:
        raise ValueError("plan count or size outside bounds")
    return entries

def msys(p):
    s = str(p.resolve()).replace("\\", "/")
    return "/" + s[0].lower() + s[2:] if re.match(r"^[A-Za-z]:/", s) else s

def verify_release(repo, suite, gpgv, keyring, now):
    p = repo / "dists" / suite / "InRelease"
    proc = subprocess.run([str(gpgv), "--status-fd", "2", "--keyring", msys(keyring),
                           "--output", "-", msys(p)], capture_output=True, check=True)
    if not re.search(rb"(?m)^\[GNUPG:\] VALIDSIG " + SIGNER + rb" ", proc.stderr):
        raise ValueError("unrecognized release signer")
    signed = proc.stdout.decode("utf-8")
    fields = dict(re.findall(r"(?m)^(Suite|Codename|Date|Valid-Until): (.+)$", signed))
    if fields.get("Suite") != suite or fields.get("Codename") != "resolute":
        raise ValueError("release suite mismatch")
    timestamp = email.utils.parsedate_to_datetime(fields["Date"])
    if timestamp > now + dt.timedelta(minutes=5):
        raise ValueError("future release")
    if suite != "resolute" and now - timestamp > dt.timedelta(hours=48):
        raise ValueError("changing release stale")
    if "Valid-Until" in fields and now > email.utils.parsedate_to_datetime(fields["Valid-Until"]):
        raise ValueError("release expired")
    hashes = {}
    lines = signed.splitlines()
    start = lines.index("SHA256:") + 1
    for line in lines[start:]:
        if not line.startswith(" "):
            break
        checksum, length, name = line.split()
        if name in hashes:
            raise ValueError("duplicate signed index")
        hashes[name] = (int(length), checksum)
    return hashes

def paragraphs(file):
    fields = {}
    with lzma.open(file, "rt", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                if fields:
                    yield fields
                fields = {}
            elif line[0] not in " \t":
                key, sep, val = line.partition(":")
                if sep and key in ("Filename", "Size", "SHA256", "MD5sum"):
                    if key in fields:
                        raise ValueError("duplicate package field")
                    fields[key] = val.strip()
        if fields:
            yield fields

def resolve(repo, entries, gpgv, keyring, now):
    found = {}
    for suite in SUITES:
        hashes = verify_release(repo, suite, gpgv, keyring, now)
        for comp in COMPONENTS:
            name = f"{comp}/binary-amd64/Packages.xz"
            p = repo / "dists" / suite / name
            expected_size, expected_hash = hashes[name]
            if p.stat().st_size != expected_size or digest(p) != expected_hash:
                raise ValueError("package index hash mismatch")
            for fields in paragraphs(p):
                rel = fields.get("Filename")
                if rel not in entries:
                    continue
                size, md5 = entries[rel]
                sha = fields.get("SHA256", "")
                if not re.fullmatch(r"[0-9a-f]{64}", sha) or int(fields["Size"]) != size:
                    raise ValueError("signed package size or hash mismatch")
                if fields.get("MD5sum", md5) != md5:
                    raise ValueError("plan MD5 disagrees with signed index")
                if rel in found and found[rel][0] != sha:
                    raise ValueError("ambiguous signed package digest")
                if rel not in found:
                    found[rel] = (sha, set())
                found[rel][1].add("security.ubuntu.com" if suite == "resolute-security" else "archive.ubuntu.com")
    if found.keys() != entries.keys():
        raise ValueError(f"only {len(found)}/{len(entries)} plan entries resolved")
    return found

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def acquire(repo, rel, size, sha, hosts):
    target = repo / safe_path(rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.is_file() and target.stat().st_size == size and digest(target) == sha:
            return size
        raise ValueError("existing payload mismatch")
    part = target.with_name(target.name + ".partial")
    if part.exists():
        raise ValueError("partial payload exists")
    opener = urllib.request.build_opener(NoRedirect())
    last = None
    for host in sorted(hosts) + [h for h in HOSTS if h not in hosts]:
        url = "https://" + host + "/ubuntu/" + urllib.parse.quote(rel, safe="/+~._-")
        try:
            with opener.open(url, timeout=45) as response, part.open("xb") as f:
                h = hashlib.sha256()
                total = 0
                while block := response.read(1024 * 1024):
                    total += len(block)
                    if total > size:
                        raise ValueError("payload exceeds signed size")
                    h.update(block)
                    f.write(block)
                if total != size or h.hexdigest() != sha:
                    raise ValueError("payload digest/size mismatch")
            part.rename(target)
            return size
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            last = e
    raise RuntimeError("package unavailable at both official mirrors") from last

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--gpgv", type=Path, required=True)
    ap.add_argument("--keyring", type=Path, required=True)
    ap.add_argument("--count", type=int, required=True)
    ap.add_argument("--resolve-only", action="store_true")
    a = ap.parse_args()
    if not 1 <= a.count <= 1000:
        raise ValueError("count out of bounds")
    entries = read_plan(a.plan, a.count)
    found = resolve(a.repo, entries, a.gpgv, a.keyring, dt.datetime.now(dt.timezone.utc))
    print(f"SIGNED_MATCH {len(found)}/{len(entries)} bytes={sum(x[0] for x in entries.values())}", flush=True)
    if a.resolve_only:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(acquire, a.repo, rel, entries[rel][0], sha, hosts)
                for rel, (sha, hosts) in found.items()]
        n = total = 0
        for f in concurrent.futures.as_completed(jobs):
            total += f.result()
            n += 1
            if n % 20 == 0 or n == len(jobs):
                print(f"PAYLOAD_VERIFIED {n}/{len(jobs)} bytes={total}", flush=True)
    print(f"COMPLETE {n} {total}", flush=True)

if __name__ == "__main__":
    main()
