"""Disk-backed Toggle PCM. The live STT reader only needs len and bounded slices."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from . import audio


def _mapping(directory, claim):
    # Never put device-supplied strings in paths.
    key = hashlib.sha256(claim.request_id.encode()).hexdigest()
    return Path(directory) / "voice-receipts" / key


def evidence(directory, claim):
    """Bind the source to a specific attachment across gateway restarts."""
    try:
        record = json.loads(_mapping(directory, claim).read_bytes())
        if record[:2] == [claim.size, claim.sha256]:
            return tuple(record[2:])
    except (OSError, ValueError, TypeError):
        pass
    return None


def _save(directory, claim, attachment):
    path = _mapping(directory, claim)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump([claim.size, claim.sha256, *attachment], f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        Path(tmp).unlink(missing_ok=True)


def clean_stale(cache):
    """Remove only Toggle conversion outputs whose process has exited."""
    for path in Path(cache).glob("hg-toggle-*"):
        match = re.fullmatch(r"hg-toggle-([1-9][0-9]{0,9})-[a-z0-9_]{8}\.(?:wav|ogg)", path.name)
        if not match or path.is_symlink():
            continue
        try:
            # Signal 0 is a read-only process existence check on POSIX.
            if os.name == "posix":
                os.kill(int(match[1]), 0)
        except ProcessLookupError:
            path.unlink(missing_ok=True)
        except (OSError, OverflowError):
            continue


class Recording:
    maximum = 2_000_000_000

    def __init__(self, directory):
        Path(directory).mkdir(parents=True, exist_ok=True, mode=0o700)
        self._file = tempfile.TemporaryFile(dir=directory, buffering=0)
        self._hash = hashlib.sha256()
        self._size = 0
        self._check_at = 0

    @property
    def closed(self):
        return self._file.closed

    def close(self):
        self._file.close()

    @property
    def digest(self):
        return self._hash.hexdigest()

    def __len__(self):
        return self._size

    def __getitem__(self, item):
        start, stop, step = item.indices(self._size)
        if step != 1 or not 0 <= stop - start <= 65536:
            raise ValueError("invalid PCM window")
        data = os.pread(self._file.fileno(), stop - start, start)
        if len(data) != stop - start:
            raise OSError("short recording read")
        return data

    def append(self, data):
        if not data or len(data) % 2 or len(data) > 1280 or self._size + len(data) > self.maximum:
            raise ValueError("invalid audio frame or size")
        if self._size >= self._check_at:
            if shutil.disk_usage(self._file.fileno()).free < 32 << 20:
                raise OSError("low disk space")
            self._check_at = self._size + (1 << 20)
        if self._file.write(data) != len(data):
            raise OSError("short recording write")
        self._hash.update(data)
        self._size += len(data)

    def publish(self, cache, directory, claim, limit):
        """Run off the socket loop. The adapter hands this one file to native admission."""
        if (claim.size, claim.sha256) != (len(self), self.digest):
            raise ValueError("recording mismatch")
        limit = min(limit, 128 << 20) if limit > 0 else 128 << 20
        compress = self._size + 44 > limit
        cache = Path(cache)
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(cache).free < min(limit, self._size + 44) + (32 << 20):
            raise OSError("low cache space")
        fd, name = tempfile.mkstemp(prefix=f"hg-toggle-{os.getpid()}-", suffix=".ogg" if compress else ".wav", dir=cache)
        path = Path(name)
        try:
            with os.fdopen(fd, "w+b") as out:
                self._file.seek(0)
                if compress:
                    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "s16le",
                                    "-ar", "16000", "-ac", "1", "-i", "pipe:0", "-c:a", "libopus",
                                    "-b:a", "24k", "-f", "ogg", "pipe:1"], stdin=self._file,
                                   stdout=out, stderr=subprocess.DEVNULL, env=audio.ffmpeg_env(),
                                   timeout=1800, check=True)
                else:
                    header = bytearray(audio.wav_bytes(b"", 16000))
                    struct.pack_into("<I", header, 4, self._size + 36)
                    struct.pack_into("<I", header, 40, self._size)
                    out.write(header)
                    shutil.copyfileobj(self._file, out, 1 << 20)
                out.flush()
                os.fsync(out.fileno())
                size = os.fstat(out.fileno()).st_size
                if not 0 < size <= limit or (not compress and size != self._size + 44):
                    raise OSError("attachment size")
                out.seek(0)
                _save(directory, claim, (size, hashlib.file_digest(out, "sha256").hexdigest()))
            return path, "audio/ogg" if compress else "audio/wav"
        except BaseException:
            path.unlink(missing_ok=True)
            raise
