"""Read Hugging Face repositories remotely, fetching only the byte ranges needed."""
import io
import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

from analyzer import INFO, PASS, RANK, REVIEW, LimitExceeded, Report, analyze, file_type
from config import MAX_FILE_BYTES, MAX_SCAN_BYTES, MAX_SCAN_SECONDS, MAX_SOURCE, MB, parallel_map
from deps import analyze_dependencies

HUB = "https://huggingface.co"
REPO_RE = re.compile(r"[\w-][\w.-]*/[\w-][\w.-]*", re.ASCII)
MAX_FILES = 300
MAX_PAGES = 20
PAGE_SIZE = 1000  # Hub default
BLOCK = 64 * 1024


class HubError(Exception):
    pass


def _check_url(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not (host == "huggingface.co" or host.endswith((".huggingface.co", ".hf.co"))):
        raise urllib.error.URLError(f"unexpected host {host}")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_Redirects)


def _open(url, headers=None):
    _check_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "ModelSentinel/1.0", **(headers or {})})
    return _opener.open(request, timeout=20)


class Budget:
    """Download and time allowance shared by every file of a scan."""

    def __init__(self):
        self.left, self.deadline, self.lock = MAX_SCAN_BYTES, time.monotonic() + MAX_SCAN_SECONDS, threading.Lock()

    def spend(self, count):
        if time.monotonic() > self.deadline:
            raise LimitExceeded("scan time limit reached")
        with self.lock:
            if count > self.left:
                raise LimitExceeded("scan download limit reached")
            self.left -= count


class RemoteFile(io.RawIOBase):
    def __init__(self, url, size, budget):
        self.url, self.size, self.budget, self.pos, self.used = url, size, budget, 0, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = max(0, offset + {io.SEEK_SET: 0, io.SEEK_CUR: self.pos, io.SEEK_END: self.size}[whence])
        return self.pos

    def readinto(self, buffer):
        count = min(len(buffer), self.size - self.pos)
        if count <= 0:
            return 0
        self.used += count
        if self.used > MAX_FILE_BYTES:
            raise LimitExceeded("file needs more data than the per-file limit")
        self.budget.spend(count)
        with _open(self.url, {"Range": f"bytes={self.pos}-{self.pos + count - 1}"}) as response:
            if response.status == 206:
                data = response.read(count)
                self.url = response.url  # skip the redirect next time
            elif self.size <= MAX_FILE_BYTES:
                data = response.read(self.size)[self.pos:self.pos + count]
            else:
                raise OSError("server does not support partial reads")
        if len(data) != count:
            raise OSError("server returned less data than expected")
        buffer[:count] = data
        self.pos += count
        return count


class BoundedReader(io.BufferedReader):
    """Refuse absurd read sizes, which a hostile pickle can request."""

    def read(self, size=-1):
        if size is None or size < 0 or size > MAX_FILE_BYTES:
            raise LimitExceeded("read larger than the per-file limit")
        return super().read(size)


def _get_json(url):
    try:
        with _open(url) as response:
            return json.loads(response.read(50 * MB)), response.headers.get("Link") or ""
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise HubError("Repository not found, private or gated.") from None
        raise HubError(f"Hub API returned {exc.code}.") from None
    except (OSError, ValueError) as exc:
        raise HubError(f"Hub API unreachable: {exc}") from None


def list_files(repo, revision):
    files, url = [], f"{HUB}/api/models/{repo}/tree/{revision}?recursive=true"
    for _ in range(MAX_PAGES):
        page, link = _get_json(url)
        files += [f for f in page if f.get("type") == "file"]
        following = re.search(r'<([^>]+)>;\s*rel="next"', link)
        if not following:
            return files, len(page) < PAGE_SIZE  # a full page without a link: assume more files
        url = following[1]
    return files, False


class Plan:
    """What a scan will read, listed before any file is opened."""

    def __init__(self, repo, revision, targets, skipped, complete):
        self.repo, self.revision, self.targets = repo, revision, targets
        self.skipped, self.complete = skipped, complete

    def url(self, entry):
        return f"{HUB}/{self.repo}/resolve/{self.revision}/{quote(entry['path'])}"


def plan(repo):
    if not REPO_RE.fullmatch(repo):
        raise HubError("Invalid repository name.")
    revision = _get_json(f"{HUB}/api/models/{repo}")[0].get("sha")
    if not re.fullmatch(r"[0-9a-f]{40}", revision or ""):
        raise HubError("Hub API did not return a revision.")
    files, complete = list_files(repo, revision)

    order = {"pickle": 0, "dependencies": 1, "python": 2, "safetensors": 3, "other": 4}
    targets = sorted((f for f in files if file_type(f["path"]) in order),
                     key=lambda f: order[file_type(f["path"])])
    skipped = [f["path"] for f in files if file_type(f["path"]) == "unsupported"]
    skipped += [f["path"] for f in targets[MAX_FILES:]]
    return Plan(repo, revision, targets[:MAX_FILES], skipped, complete)


def analyze_plan(plan):
    skipped, complete, budget = plan.skipped, plan.complete, Budget()

    def run(entry):
        path, size = entry["path"], entry.get("size") or 0
        remote = RemoteFile(plan.url(entry), size, budget)
        stream = BoundedReader(remote, BLOCK)
        if file_type(path) != "dependencies":
            return analyze(path, stream, size)
        try:
            if size > MAX_SOURCE:
                raise LimitExceeded("file too large")
            return analyze_dependencies(path, stream.read(size))
        except (LimitExceeded, OSError) as exc:
            report = Report("Python dependencies")
            report.add(REVIEW, f"Analysis incomplete: {exc}"[:220])
            return report.as_dict(path)

    results = [r for r in parallel_map(run, plan.targets) if r]
    results.sort(key=lambda r: -RANK[r["state"]])

    verdict = max((r["state"] for r in results), key=RANK.get, default=REVIEW)
    if verdict == INFO:
        verdict = PASS if any(r["state"] == PASS for r in results) else REVIEW
    if RANK[verdict] < RANK[REVIEW] and (skipped or not complete):
        verdict = REVIEW
    return {"repository": plan.repo, "revision": plan.revision, "verdict": verdict, "files": results,
            "not_analyzed": skipped, "file_inventory_complete": complete,
            "bytes_read": MAX_SCAN_BYTES - budget.left}


def scan(repo):
    return analyze_plan(plan(repo))
