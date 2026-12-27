"""Check declared Python dependencies against the public OSV database (osv.dev).

Only package names and versions declared in the scanned repository are sent to OSV.
Nothing is installed or resolved: transitive dependencies are not covered.
"""
import json
import re
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from analyzer import DANGER, REVIEW, Report, is_dependency_file

OSV_URL = "https://api.osv.dev/v1/query"
MAX_PACKAGES = 150
MAX_PAGES = 5
SEVERITIES = ["unknown", "LOW", "MODERATE", "HIGH", "CRITICAL"]

REQUIREMENT = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*"
    r"(?P<rest>@.*|\(?\s*(?:(?:===|==|~=|!=|<=|>=|<|>)[^;]*)?)\s*(?:;.*)?")
EXACT = re.compile(r"={2,3}\s*v?([0-9][A-Za-z0-9.!_-]*)(?:\+[A-Za-z0-9._-]+)?")


def parse_requirement(text, report, packages):
    """Add (name, exact version or None) to packages."""
    match = REQUIREMENT.fullmatch(text.strip())
    if not match:
        report.add(REVIEW, f"Dependency not understood: {text.strip()[:80]}")
        return
    name = re.sub(r"[-_.]+", "-", match["name"]).lower()
    spec = match["rest"].strip(" ()")
    if spec.startswith("@"):
        report.add(REVIEW, f"{name}: installed from a direct link, not checked ({spec[1:].strip()[:80]})")
        return
    exact = EXACT.fullmatch(spec)
    packages[name, exact[1] if exact else None] = True


def parse_requirements_txt(text, report, packages):
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*", "", line).strip()
        if not line:
            continue
        include = re.match(r"(?:-r|-c|--requirement|--constraint)[\s=]*(\S+)", line)
        if include:
            if not is_dependency_file(include[1]):
                report.add(REVIEW, f"Includes another file that was not checked: {include[1][:80]}")
        elif re.match(r"(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)\b", line):
            if not re.search(r"[\s=]https://(pypi\.org|download\.pytorch\.org)/", line):
                report.add(REVIEW, f"Uses a third-party package source: {line[:100]}")
        elif line.startswith(("-e", "--editable")) or re.match(r"(git\+|https?:|file:|\.{0,2}/)", line):
            report.add(REVIEW, f"Installed from a direct link, not checked: {line[:100]}")
        elif not line.startswith("-"):
            parse_requirement(re.split(r"\s--", line)[0], report, packages)


def parse_pyproject(text, report, packages):
    data = tomllib.loads(text)
    project = data.get("project", {})
    groups = [data.get("build-system", {}).get("requires", []), project.get("dependencies", []),
              *project.get("optional-dependencies", {}).values(), *data.get("dependency-groups", {}).values()]
    for item in (i for group in groups for i in group):
        if isinstance(item, str):
            parse_requirement(item, report, packages)
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {}),
              *(g.get("dependencies", {}) for g in poetry.get("group", {}).values())]
    for name, value in (pair for table in tables for pair in table.items()):
        if name.lower() == "python":
            continue
        if isinstance(value, dict) and "version" not in value:
            report.add(REVIEW, f"{name}: installed from a direct link, not checked")
            continue
        version = value["version"] if isinstance(value, dict) else value
        # In Poetry a bare version is an exact pin.
        exact = re.fullmatch(r"(?:==)?\s*([0-9][A-Za-z0-9.!_-]*)", str(version).strip())
        packages[re.sub(r"[-_.]+", "-", name).lower(), exact[1] if exact else None] = True


def query_osv(name, version):
    query = {"package": {"name": name, "ecosystem": "PyPI"}}
    if version:
        query["version"] = version
    found = []
    for _ in range(MAX_PAGES):
        request = urllib.request.Request(OSV_URL, json.dumps(query).encode(),
                                         {"Content-Type": "application/json", "User-Agent": "ModelSentinel/1.0"})
        with urllib.request.urlopen(request, timeout=20) as response:
            page = json.load(response)
        found += page.get("vulns", [])
        if not page.get("next_page_token"):
            return found
        query["page_token"] = page["next_page_token"]
    raise OSError("too many results")


def _release(version):
    numbers = re.match(r"(?:\d+!)?(\d+(?:\.\d+)*)", version)
    parts = [int(n) for n in numbers[1].split(".")] if numbers else []
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def _group(vulns):
    """Merge records describing the same flaw (GHSA, PYSEC and CVE aliases)."""
    groups = []
    for vuln in vulns:
        ids, members = {vuln["id"], *vuln.get("aliases", [])}, [vuln]
        for other in [g for g in groups if g[0] & ids]:
            groups.remove(other)
            ids, members = ids | other[0], members + other[1]
        groups.append((ids, members))
    return groups


# OSV has no uniform label for hijacked packages, so advisory wording is used as a fallback.
MALICIOUS_TEXT = re.compile(
    r"embedded malicious code|\b(?:releases?|versions?|package|project)\b[^.]{0,60}"
    r"\b(?:contained malicious|(?:was|were) taken over)", re.I)


def is_malicious(vuln):
    return (vuln["id"].startswith("MAL-")
            or "CWE-506" in ((vuln.get("database_specific") or {}).get("cwe_ids") or [])
            or bool(MALICIOUS_TEXT.search(f"{vuln.get('summary', '')}\n{vuln.get('details', '')}")))


def describe(name, version, vulns, report):
    vulns = [v for v in vulns if not v.get("withdrawn")]
    malicious = sorted(v["id"] for v in vulns if is_malicious(v))
    if malicious:
        report.add(DANGER if version else REVIEW,
                   f"{name} {version}: known malicious package ({', '.join(malicious[:3])})" if version else
                   f"{name}: malicious releases are known and no exact version is set ({', '.join(malicious[:3])})")
    if not version:
        return
    flaws = []
    fixes, unfixed = [], 0
    for ids, members in _group([v for v in vulns if not is_malicious(v)]):
        severity = max((str((m.get("database_specific") or {}).get("severity", "")).upper() for m in members),
                       key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else 0)
        rank = SEVERITIES.index(severity) if severity in SEVERITIES else 0
        flaws.append((rank, min((i for i in ids if i.startswith("CVE-")), default=min(ids))))
        candidates = [event["fixed"] for m in members for a in m.get("affected", [])
                      if re.sub(r"[-_.]+", "-", a.get("package", {}).get("name", "")).lower() == name
                      for r in a.get("ranges", []) if r.get("type") == "ECOSYSTEM"
                      for event in r.get("events", []) if "fixed" in event
                      and _release(event["fixed"]) > _release(version)]
        if candidates:
            fixes.append(min(candidates, key=_release))
        else:
            unfixed += 1
    if not flaws:
        return
    flaws.sort(key=lambda f: (-f[0], f[1]))
    listed = ", ".join(f[1] for f in flaws[:4]) + ("…" if len(flaws) > 4 else "")
    message = f"{name} {version}: {len(flaws)} known flaw(s), highest severity {SEVERITIES[flaws[0][0]]} ({listed})"
    if fixes:
        message += f"; fixed in {max(fixes, key=_release)}" + (f", except {unfixed} without a listed fix" if unfixed else "")
    else:
        message += "; no fixed version listed"
    report.add(REVIEW, message)


def analyze_dependencies(path, data, query=query_osv):
    report, packages = Report("Python dependencies"), {}
    try:
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
        (parse_pyproject if path.lower().endswith(".toml") else parse_requirements_txt)(text, report, packages)
    except Exception as exc:  # untrusted input: any odd structure means "not checked"
        report.add(REVIEW, f"Dependency file could not be read ({type(exc).__name__})")

    selected = list(packages)[:MAX_PACKAGES]
    if len(packages) > MAX_PACKAGES:
        report.add(REVIEW, f"Only the first {MAX_PACKAGES} packages were checked")

    def lookup(package):
        try:
            return query(*package)
        except (OSError, ValueError):
            return None

    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lookup, selected))
    failed = [name for (name, _), answer in zip(selected, answers) if answer is None]
    if failed:
        report.add(REVIEW, f"OSV lookup failed for {len(failed)} package(s): {', '.join(failed[:5])}")
    for (name, version), answer in zip(selected, answers):
        if answer:
            describe(name, version, answer, report)
    loose = [name for name, version in packages if not version]
    if loose:
        report.add(REVIEW, f"{len(loose)} package(s) without an exact version, flaws not checked: "
                   + ", ".join(loose[:10]) + ("…" if len(loose) > 10 else ""))
    result = report.as_dict(path, limit=MAX_PACKAGES)
    result["packages"] = len(packages)
    result["packages_checked"] = sum(1 for (_, v), a in zip(selected, answers) if v and a is not None)
    return result
