"""Glue between worker.js and the analysis code. Runs only in Pyodide, inside a web worker."""
import io
import json
import urllib.error

from js import XMLHttpRequest
from pyodide.ffi import JsException

import deps
import hub

_prefetched, _plan = {}, None


class _Response(io.BytesIO):
    def __init__(self, status, url, headers, data):
        super().__init__(data)
        self.status, self.url, self.headers = status, url, headers


def _request(url, headers=None, body=None):
    xhr = XMLHttpRequest.new()
    xhr.open("POST" if body else "GET", url, False)  # synchronous is allowed in a worker
    xhr.responseType = "arraybuffer"
    xhr.timeout = 20000
    for name, value in (headers or {}).items():
        xhr.setRequestHeader(name, value)
    try:
        xhr.send(body)
    except JsException:
        raise urllib.error.URLError("network error") from None
    if not 200 <= xhr.status < 300:
        raise urllib.error.HTTPError(url, xhr.status, xhr.statusText or "error", {}, None)
    link = xhr.getResponseHeader("Link") if url.startswith(hub.HUB + "/api/") else None
    return _Response(xhr.status, url, {"Link": link}, xhr.response.to_py().tobytes())


def _open(url, headers=None):
    hub._check_url(url)
    wanted = (headers or {}).get("Range")
    if wanted:
        first, last = map(int, wanted.removeprefix("bytes=").split("-"))
        for offset, data in _prefetched.get(url, ()):
            if offset <= first and last < offset + len(data):
                return _Response(206, url, {}, data[first - offset:last + 1 - offset])
    return _request(url, headers)


hub._open = _open
deps.post_json = lambda url, payload: json.load(_request(url, body=json.dumps(payload)))


def plan(repo):
    """List the repository; return the files whose main blocks worker.js should download."""
    global _plan
    _prefetched.clear()
    try:
        _plan = hub.plan(repo)
    except hub.HubError as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps({"blocks": [{"url": _plan.url(f), "fileSize": f["size"]} for f in _plan.targets if f.get("size")],
                       "blockSize": hub.BLOCK, "limit": hub.MAX_FILE_BYTES})


def store(url, offset, data):
    _prefetched.setdefault(url, []).append((offset, data.to_py().tobytes()))


def finish():
    try:
        return json.dumps(hub.analyze_plan(_plan))
    finally:
        _prefetched.clear()
