"""Limits and parallelism. The analysis runs either in a visitor's browser (Pyodide) or natively."""
import sys
from concurrent.futures import ThreadPoolExecutor

MB = 1024 * 1024
BROWSER = sys.platform == "emscripten"


def _limit(native, browser):
    return browser if BROWSER else native


MAX_PICKLE_OPS = _limit(3_000_000, 1_500_000)
MAX_MEMBER = _limit(64 * MB, 16 * MB)       # one pickle inside a PyTorch archive
MAX_SOURCE = _limit(5 * MB, 1 * MB)         # one Python or dependency file
MAX_FILE_BYTES = _limit(64 * MB, 16 * MB)   # bytes read from one file
MAX_SCAN_BYTES = _limit(512 * MB, 256 * MB)
MAX_SCAN_SECONDS = 180


def parallel_map(function, items, workers=16):
    if BROWSER:  # no threads there; worker.js downloads file headers in parallel instead
        return [function(item) for item in items]
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(function, items))
