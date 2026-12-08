"""Resource budgets for the isolated, quiescent qualification workspace."""
import stat
from pathlib import Path

MAX_ENTRIES = 50_000
MAX_BYTES = 2 * 1024**3
MAX_JSON_BYTES = 32 * 1024**2
MAX_TEXT_BYTES = 32 * 1024**2


class Budget:
    def __init__(self):
        self.entries = 0
        self.bytes = 0

    def add(self, size):
        self.entries += 1
        self.bytes += size
        if self.entries > MAX_ENTRIES or self.bytes > MAX_BYTES:
            raise ValueError('Evidence resource budget exceeded')


def read_text(path: Path, limit=None, *, errors='strict'):
    """Bound a metadata read even if the file changes size during reading."""
    limit = MAX_TEXT_BYTES if limit is None else limit
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError(f'Invalid or oversized metadata: {path}')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'Oversized metadata: {path}')
    return data.decode('utf-8', errors=errors)
