"""Follow a Suricata EVE JSON file across rotation.

The position (inode + offset) is kept in memory and saved by the caller, so a
restart continues where it stopped instead of replaying the whole file or
skipping lines. A new inode (logrotate) or a shorter file (copytruncate)
starts from the beginning of the new file, and so does a file that was truncated and has grown past the old
position again: its beginning differs from the one remembered.
"""
import hashlib
import json
import os
import re
import time

HEAD = 256                      # bytes at the start of the file that tell its content apart
_TYPE = re.compile(rb'"event_type":\s*"([^"]*)"')     # inside a text the quotes are escaped, so this is a key


class EveTail:
    def __init__(self, path, position=None, max_lines=200000, max_bytes=4 * 1024 * 1024, wanted=None):
        self.path = path
        self.max_lines = max_lines
        self.max_bytes = max_bytes      # one batch must fit into the unit's MemoryMax once parsed
        self.wanted = {w.encode() for w in wanted} if wanted else None   # other event types are not parsed
        self.more = False
        self.error = ""                 # why nothing can be read: "missing", "unreadable" or the text of the error
        self.grown_at = None            # monotonic time the log grew last
        pos = position or {}
        self.inode = pos.get("inode")
        self.offset = pos.get("offset")
        self.head = pos.get("head")     # [length, sha256] of the start of the file, all of it already read

    def position(self):
        out = {"inode": self.inode, "offset": self.offset}
        if self.head:
            out["head"] = self.head
        return out

    @staticmethod
    def _head(f, length):
        f.seek(0)
        return [length, hashlib.sha256(f.read(length)).hexdigest()]

    def age(self):
        """Seconds since Suricata wrote the last event; None when the log has not been seen yet."""
        return None if self.grown_at is None else int(time.monotonic() - self.grown_at)

    def _rotated(self):
        """The file read so far, renamed by a rotation (eve.json.1, eve.json-20261201), when a rest of it waits."""
        folder, name = os.path.split(self.path)
        try:
            for entry in os.scandir(folder or "."):
                if entry.name.startswith(name) and entry.name != name and entry.inode() == self.inode:
                    return entry.path if entry.stat(follow_symlinks=False).st_size > self.offset else None
        except OSError:
            pass
        return None

    def read(self):
        """Return parsed events appended since the last call, at most one batch; `more` says another one waits."""
        self.more = False
        try:
            events = self._read()
            self.error = ""
            return events
        except FileNotFoundError:
            self.error = "missing"
        except PermissionError:
            self.error = "unreadable"
        except OSError as e:
            self.error = str(e)[:200]
        return []

    def _read(self):
        st = os.stat(self.path)
        if self.grown_at is None:
            self.grown_at = time.monotonic() - max(0, time.time() - st.st_mtime)
        if self.inode is None or self.offset is None:
            # First run: start at the end, old history is not reported.
            with open(self.path, "rb") as f:    # refused now, not a minute later
                self.head = self._head(f, min(HEAD, st.st_size))
            self.inode, self.offset = st.st_ino, st.st_size
            return []
        old = self._rotated() if st.st_ino != self.inode else None
        if old is None and (st.st_ino != self.inode or st.st_size < self.offset):
            self.inode, self.offset, self.head = st.st_ino, 0, None
        events, size = [], 0
        with open(old or self.path, "rb") as f:
            if self.head and self.head[0] and self._head(f, self.head[0]) != self.head:
                self.offset = 0             # truncated and written anew, longer than what was read before
            f.seek(self.offset)
            for _ in range(self.max_lines):
                line = f.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    break  # incomplete line, read it next time
                self.offset += len(line)
                size += len(line)
                kind = _TYPE.search(line) if self.wanted else None
                if not kind or kind.group(1) in self.wanted:
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        pass
                if size >= self.max_bytes:
                    break
            self.more = size >= self.max_bytes or len(events) >= self.max_lines
            self.head = self._head(f, min(HEAD, self.offset))
        if size:
            self.grown_at = time.monotonic()
        if old and not self.more:       # its end was reached (at most half a line is left): on to the new file
            self.inode, self.offset, self.more, self.head = st.st_ino, 0, True, None
        return events


def last_json_line(path, chunk=65536, limit=4 * 1024 * 1024):
    """Last complete JSON line of a file (stats.json is append-only). With many threads one line is longer than a
    chunk: then more of the end is read, up to `limit`."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            while True:
                f.seek(max(0, size - chunk))
                for line in reversed(f.read(chunk).splitlines()):
                    try:
                        return json.loads(line)
                    except ValueError:
                        continue
                if chunk >= min(size, limit):
                    return None
                chunk *= 4
    except OSError:
        return None
