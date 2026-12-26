"""Follow a Suricata EVE JSON file across rotation.

The position (inode + offset) is kept in memory and saved by the caller, so a
restart continues where it stopped instead of replaying the whole file or
skipping lines. A new inode (logrotate) or a shorter file (copytruncate)
starts from the beginning of the new file.
"""
import json
import os


class EveTail:
    def __init__(self, path, position=None, max_lines=200000, max_bytes=4 * 1024 * 1024):
        self.path = path
        self.max_lines = max_lines
        self.max_bytes = max_bytes      # one batch must fit into the unit's MemoryMax once parsed
        self.more = False
        pos = position or {}
        self.inode = pos.get("inode")
        self.offset = pos.get("offset")

    def position(self):
        return {"inode": self.inode, "offset": self.offset}

    def read(self):
        """Return parsed events appended since the last call, at most one batch; `more` says another one waits."""
        self.more = False
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return []
        if self.inode is None or self.offset is None:
            # First run: start at the end, old history is not reported.
            self.inode, self.offset = st.st_ino, st.st_size
            return []
        if st.st_ino != self.inode or st.st_size < self.offset:
            self.inode, self.offset = st.st_ino, 0
        events, size = [], 0
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            for _ in range(self.max_lines):
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    break  # incomplete line, read it next time
                self.offset += len(line)
                size += len(line)
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass
                if size >= self.max_bytes:
                    break
            self.more = size >= self.max_bytes or len(events) >= self.max_lines
        return events


def last_json_line(path, chunk=65536):
    """Last complete JSON line of a file (stats.json is append-only)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - chunk))
            lines = f.read().splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        try:
            return json.loads(line)
        except ValueError:
            continue
    return None
