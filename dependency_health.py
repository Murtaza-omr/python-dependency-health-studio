#!/usr/bin/env python3
"""Python Dependency Health Studio — CLI checker.

Checks a requirements.txt against live PyPI (standard library only):
outdated pins, known vulnerabilities in the pinned version (PyPI/OSV data),
licenses, and an upgrade suggestion per package.

Usage:
    python3 dependency_health.py requirements.txt
    python3 dependency_health.py requirements.txt --json report.json
    python3 dependency_health.py --sample

Exit codes: 1 = known vulnerabilities found; 2 = usage/IO error or packages
that could not be checked (not found / unpublished pin / fetch error); 0 = clean.
By Programmer Mortada — المبرمج مرتضى
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

SAMPLE = """\
requests==2.19.1
django==3.2.0
flask==2.0.1
pyyaml==5.3.1
pillow==8.0.0
urllib3==1.25.8
jinja2==2.11.2
cryptography==3.3.2
numpy>=1.24
pandas
"""

PRE_MAP = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}
VERSION_RE = re.compile(
    r"^(?:(\d+)!)?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?"
    r"(?:(?:[-_.]?post[-_.]?(\d*))|-(\d+))?"
    r"(?:[-_.]?dev[-_.]?(\d*))?"
    r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$"
)


def parse_version(v):
    m = VERSION_RE.match(str(v).strip().lower())
    if not m and str(v).strip().lower().startswith("v"):
        m = VERSION_RE.match(str(v).strip().lower()[1:])
    if not m:
        return None
    post = None
    if m.group(5) is not None:
        post = int(m.group(5) or 0)
    elif m.group(6) is not None:
        post = int(m.group(6))
    local = None
    if m.group(8):
        local = [int(x) if x.isdigit() else x for x in re.split(r"[-_.]", m.group(8))]
    return {
        "epoch": int(m.group(1) or 0),
        "release": [int(x) for x in m.group(2).split(".")],
        "pre": (PRE_MAP[m.group(3)], int(m.group(4) or 0)) if m.group(3) else None,
        "post": post,
        "dev": int(m.group(7) or 0) if m.group(7) is not None else None,
        "local": local,
    }


def is_prerelease(v):
    p = parse_version(v)
    return bool(p) and (p["pre"] is not None or p["dev"] is not None)


def _pre_key(p):
    if p["pre"] is None and p["post"] is None and p["dev"] is not None:
        return (-1, 0)
    if p["pre"] is None:
        return (3, 0)
    return p["pre"]


def cmp_version(a, b):
    pa, pb = parse_version(a), parse_version(b)
    if pa is None and pb is None:
        return 0
    if pa is None:
        return -1
    if pb is None:
        return 1
    if pa["epoch"] != pb["epoch"]:
        return -1 if pa["epoch"] < pb["epoch"] else 1
    length = max(len(pa["release"]), len(pb["release"]))
    for i in range(length):
        x = pa["release"][i] if i < len(pa["release"]) else 0
        y = pb["release"][i] if i < len(pb["release"]) else 0
        if x != y:
            return -1 if x < y else 1
    ka, kb = _pre_key(pa), _pre_key(pb)
    if ka != kb:
        return -1 if ka < kb else 1
    po_a = -1 if pa["post"] is None else pa["post"]
    po_b = -1 if pb["post"] is None else pb["post"]
    if po_a != po_b:
        return -1 if po_a < po_b else 1
    dv_a = float("inf") if pa["dev"] is None else pa["dev"]
    dv_b = float("inf") if pb["dev"] is None else pb["dev"]
    if dv_a != dv_b:
        return -1 if dv_a < dv_b else 1
    la, lb = pa["local"], pb["local"]
    if la is None and lb is None:
        return 0
    if la is None:
        return -1
    if lb is None:
        return 1
    for i in range(max(len(la), len(lb))):
        if i >= len(la):
            return -1
        if i >= len(lb):
            return 1
        xa, xb = la[i], lb[i]
        if xa == xb:
            continue
        if isinstance(xa, int) and isinstance(xb, int):
            return -1 if xa < xb else 1
        if isinstance(xa, int):
            return 1
        if isinstance(xb, int):
            return -1
        return -1 if xa < xb else 1
    return 0


def bump_level(pinned, latest):
    a, b = parse_version(pinned), parse_version(latest)
    if not a or not b:
        return "unknown"
    if cmp_version(pinned, latest) >= 0:
        return "ok"
    if a["epoch"] != b["epoch"]:
        return "major"
    ra = a["release"] + [0, 0]
    rb = b["release"] + [0, 0]
    if ra[0] != rb[0]:
        return "major"
    if ra[1] != rb[1]:
        return "minor"
    return "patch"


def parse_requirements(text):
    items, skipped, seen = [], [], {}
    text = text.lstrip("\ufeff").replace("\\\r\n", " ").replace("\\\n", " ")
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if " #" in line:
            line = line[: line.index(" #")].strip()
        if not line:
            continue
        line = re.sub(r"\s--hash[= ]\S+", "", line).strip()
        if not line or line.startswith("--hash="):
            continue
        if line.startswith("-"):
            reason = "include" if re.match(r"^-r(\b|\S)", line) else (
                "editable" if re.match(r"^-e\b", line) else "option")
            skipped.append({"raw": raw.strip(), "line": idx, "reason": reason})
            continue
        if re.match(r"(https?:|git\+|hg\+|svn\+|bzr\+)", line, re.I):
            skipped.append({"raw": raw.strip(), "line": idx, "reason": "url"})
            continue
        marker = ""
        if ";" in line:
            line, marker = [p.strip() for p in line.split(";", 1)]
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])\s*(?:\[([^\]]*)\])?\s*(.*)$", line)
        if not m:
            skipped.append({"raw": raw.strip(), "line": idx, "reason": "unparseable"})
            continue
        name = m.group(1)
        extras = [x.strip() for x in (m.group(2) or "").split(",") if x.strip()]
        if any(not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", x) for x in extras):
            skipped.append({"raw": raw.strip(), "line": idx, "reason": "unparseable"})
            continue
        spec_str = (m.group(3) or "").strip()
        if spec_str.startswith("(") and spec_str.endswith(")"):
            spec_str = spec_str[1:-1].strip()
        if spec_str.startswith("@"):
            skipped.append({"raw": raw.strip(), "line": idx, "reason": "url"})
            continue
        specs, ok = [], True
        if spec_str:
            for part in spec_str.split(","):
                part = part.strip()
                if not part:
                    continue
                sm = re.match(r"^(===|==|!=|<=|>=|<|>|~=)\s*([^\s,;#]+)$", part)
                if not sm:
                    ok = False
                    break
                op, ver = sm.group(1), sm.group(2)
                wild = ver.endswith(".*")
                if wild and op not in ("==", "!="):
                    ok = False
                    break
                if op == "~=" and len(ver.lstrip("v").split(".")) < 2:
                    ok = False
                    break
                if wild and not re.match(r"^(\d+!)?\d+(\.\d+)*$", ver[:-2]):
                    ok = False
                    break
                if op != "===" and parse_version(ver[:-2] if wild else ver) is None:
                    ok = False
                    break
                specs.append({"op": op, "version": ver})
        if not ok:
            skipped.append({"raw": raw.strip(), "line": idx, "reason": "unparseable"})
            continue
        key = re.sub(r"[-_.]+", "-", name.lower())
        if key in seen:
            prev = seen[key]
            prev["specs"] += specs
            for x in extras:
                if x not in prev["extras"]:
                    prev["extras"].append(x)
            if marker and prev["marker"] and marker != prev["marker"]:
                prev["dup_marker"] = True
            if marker and not prev["marker"]:
                prev["marker"] = marker
            prev["duplicate"] = True
            pins = [x["version"] for x in prev["specs"]
                    if x["op"] == "==" and not x["version"].endswith(".*")]
            if (not prev["dup_marker"] and len(pins) > 1
                    and any(cmp_version(x, pins[0]) != 0 for x in pins)):
                prev["conflict"] = True
            continue
        item = {"name": name, "extras": extras, "specs": specs, "marker": marker,
                "raw": raw.strip(), "duplicate": False, "dup_marker": False, "conflict": False}
        seen[key] = item
        items.append(item)
    return items, skipped


def pinned_version(item):
    for s in item["specs"]:
        if s["op"] in ("==", "===") and not s["version"].endswith(".*"):
            return s["version"]
    return None


def satisfies(version, specs):
    if parse_version(version) is None:
        return False
    version = str(version).split("+")[0]
    for spec in specs:
        op, v = spec["op"], spec["version"]
        if op == "===":
            if str(version) != v:
                return False
            continue
        if v.endswith(".*"):
            pv, vv = parse_version(v[:-2]), parse_version(version)
            if not pv or not vv:
                return False
            match = vv["epoch"] == pv["epoch"] and all(
                (vv["release"][j] if j < len(vv["release"]) else 0) == seg
                for j, seg in enumerate(pv["release"]))
            if op == "==" and not match:
                return False
            if op == "!=" and match:
                return False
            continue
        if parse_version(v) is None:
            return False
        c = cmp_version(version, v)
        if op == "==" and c != 0:
            return False
        if op == "!=" and c == 0:
            return False
        if op == ">=" and c < 0:
            return False
        if op == "<=" and c > 0:
            return False
        if op == ">":
            if c <= 0:
                return False
            pv, vv = parse_version(v), parse_version(version)
            if (vv["post"] is not None and pv["post"] is None
                    and vv["epoch"] == pv["epoch"] and vv["release"] == pv["release"]):
                return False
        if op == "<":
            if c >= 0:
                return False
            pv, vv = parse_version(v), parse_version(version)
            if (is_prerelease(version) and not is_prerelease(v)
                    and vv["epoch"] == pv["epoch"] and vv["release"] == pv["release"]):
                return False
        if op == "~=":
            if c < 0:
                return False
            pv = parse_version(v)
            if not pv or len(pv["release"]) < 2:
                return False
            upper = pv["release"][:-1]
            upper[-1] += 1
            upper_str = (f"{pv['epoch']}!" if pv["epoch"] else "") + ".".join(map(str, upper))
            if cmp_version(version, upper_str) >= 0:
                return False
            vv = parse_version(version)
            rel_pad = vv["release"] + [0] * max(0, len(upper) - len(vv["release"]))
            if (is_prerelease(version) and vv["epoch"] == pv["epoch"]
                    and rel_pad[:len(upper)] == upper
                    and all(x == 0 for x in vv["release"][len(upper):])):
                return False
    return True


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "dependency-health-studio/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def latest_from_releases(releases, include_pre=False):
    best = None
    for v, files in (releases or {}).items():
        if not files or all(f.get("yanked") for f in files):
            continue
        if not include_pre and is_prerelease(v):
            continue
        if parse_version(v) is None:
            continue
        if best is None or cmp_version(v, best) > 0:
            best = v
    return best


def check_package(item, include_pre=False):
    pinned = pinned_version(item)
    base = f"https://pypi.org/pypi/{urllib.parse.quote(item['name'], safe='')}"
    result = {"name": item["name"], "extras": item.get("extras", []),
              "conflict": item.get("conflict", False), "dup_marker": item.get("dup_marker", False),
              "pinned": pinned,
              "specs": item["specs"], "latest": None, "status": "error",
              "behind": 0, "license": "", "vulnerabilities": []}
    try:
        root = fetch_json(base + "/json")
    except urllib.error.HTTPError as e:
        result["status"] = "notfound" if e.code == 404 else "error"
        return result
    except Exception:
        return result
    info, releases = root.get("info") or {}, root.get("releases") or {}
    latest = latest_from_releases(releases, include_pre)
    result["latest"] = latest
    lic = (info.get("license_expression") or info.get("license") or "").strip()
    if lic and len(lic) <= 60 and "\n" not in lic:
        result["license"] = lic
    else:
        cls = [c for c in (info.get("classifiers") or []) if c.startswith("License ::")]
        result["license"] = cls[-1].split("::")[-1].strip() if cls else ""
    if pinned:
        try:
            pinned_data = fetch_json(f"{base}/{urllib.parse.quote(pinned, safe='')}/json")
        except urllib.error.HTTPError as e:
            result["status"] = "badpin" if e.code == 404 else "error"
            return result
        except Exception:
            result["status"] = "error"
            return result
        seen_cve, seen_id, vulns = set(), set(), []
        for v in (pinned_data.get("vulnerabilities") or []):
            cves = [x for x in [v.get("id")] + (v.get("aliases") or [])
                    if x and x.upper().startswith("CVE-")]
            if cves and any(c in seen_cve for c in cves):
                continue
            if not cves and v.get("id") in seen_id:
                continue
            seen_cve.update(cves)
            seen_id.add(v.get("id"))
            vulns.append({"id": v.get("id"), "aliases": v.get("aliases") or [],
                          "fixed_in": v.get("fixed_in") or [], "link": v.get("link") or ""})
        result["vulnerabilities"] = vulns
        if latest:
            result["behind"] = sum(
                1 for v, files in releases.items()
                if files and not all(f.get("yanked") for f in files)
                and (include_pre or not is_prerelease(v))
                and cmp_version(v, pinned) > 0 and cmp_version(v, latest) <= 0
            )
            level = bump_level(pinned, latest)
        else:
            level = "error"
        result["status"] = "vulnerable" if vulns else level
    elif item["specs"]:
        result["status"] = "range"
    else:
        result["status"] = "unpinned"
    return result


def health_score(results):
    penalties = {"vulnerable": (15, 45), "major": (8, 32), "minor": (4, 20),
                 "patch": (1, 8), "unpinned": (3, 12), "range": (1, 6),
                 "notfound": (5, 15), "badpin": (5, 15), "error": (2, 6)}
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    score = 100
    merged = dict(counts)
    merged["notfound"] = counts.get("notfound", 0) + counts.get("badpin", 0)
    merged["badpin"] = 0
    for status, (each, cap) in penalties.items():
        score -= min(cap, merged.get(status, 0) * each)
    return max(0, min(100, score)), counts


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check requirements.txt against live PyPI.")
    ap.add_argument("file", nargs="?", help="Path to requirements.txt")
    ap.add_argument("--sample", action="store_true", help="Check the built-in old-pins sample")
    ap.add_argument("--json", metavar="PATH", help="Also write a JSON report")
    ap.add_argument("--prereleases", action="store_true", help="Count prereleases as latest")
    args = ap.parse_args(argv)

    if args.sample and args.file:
        ap.error("give either a requirements file or --sample, not both")
    if args.sample:
        text = SAMPLE
    elif args.file:
        try:
            with open(args.file, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as e:
            print(f"Cannot read {args.file}: {e}", file=sys.stderr)
            return 2
    else:
        ap.error("give a requirements file or --sample")

    items, skipped = parse_requirements(text)
    if not items:
        print("No valid packages to check.", file=sys.stderr)
        return 2
    results = [check_package(it, args.prereleases) for it in items]
    score, counts = health_score(results)

    print(f"Python Dependency Health — {len(results)} packages, score {score}/100")
    print("-" * 72)
    for r in results:
        spec_label = r["pinned"] or ",".join(
            f"{x['op']}{x['version']}" for x in r.get("specs", [])) or "(unpinned)"
        flow = f"{spec_label} -> {r['latest'] or '?'}"
        extra = f"  [{r['behind']} releases behind]" if r["behind"] else ""
        flags = (" CONFLICTING-PINS" if r.get("conflict") else "") + \
            (" MULTI-MARKER" if r.get("dup_marker") else "")
        print(f"{r['name']:<22} {flow:<28} {r['status'].upper()}{extra}{flags}")
        for v in r["vulnerabilities"]:
            fixed = ", ".join(v["fixed_in"]) or "?"
            print(f"    ! {v['id']} ({', '.join(v['aliases'])}) fixed in {fixed}")
    if skipped:
        print(f"Skipped {len(skipped)} unsupported line(s): " +
              ", ".join(s["raw"] for s in skipped))
    print("-" * 72)
    print("Counts:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    if args.json:
        report = {"generated": datetime.now(timezone.utc).isoformat(),
                  "by": "Python Dependency Health Studio — Programmer Mortada",
                  "score": score, "counts": counts, "skipped": skipped, "packages": results}
        try:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
        except OSError as e:
            print(f"Cannot write {args.json}: {e}", file=sys.stderr)
            return 2
        print(f"JSON report written to {args.json}")

    if counts.get("vulnerable"):
        return 1
    if counts.get("error") or counts.get("notfound") or counts.get("badpin"):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
