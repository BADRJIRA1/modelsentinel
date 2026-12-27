"""Limits. Smaller ones apply when hosted on Render's free plan (512 MB RAM, 0.1 CPU)."""
import os

MB = 1024 * 1024
PUBLIC_HOST = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").lower()  # set by Render itself
PUBLIC = bool(PUBLIC_HOST)


def _limit(local, public):
    return public if PUBLIC else local


MAX_PICKLE_OPS = _limit(3_000_000, 500_000)
MAX_MEMBER = _limit(64 * MB, 2 * MB)       # one pickle inside a PyTorch archive
MAX_SOURCE = _limit(5 * MB, MB // 4)       # one Python or dependency file
MAX_FILE_BYTES = _limit(64 * MB, 2 * MB)   # bytes read from one file
MAX_SCAN_BYTES = _limit(512 * MB, 64 * MB)
MAX_SCAN_SECONDS = _limit(180, 90)
WORKERS = _limit(16, 8)

# Public mode only.
SCANS_PER_HOUR_PER_IP = 10
SCANS_PER_HOUR = 60
CACHE_SECONDS = 900
CACHE_SIZE = 20
