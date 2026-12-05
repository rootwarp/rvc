#!/usr/bin/env python3
"""Copy rvc.log and the signer logs out of the devnet data dir into a run.

run.sh calls this before down.sh purges the data dir. Each directory is opened
with O_NOFOLLOW relative to its parent, from DATA_DIR down to the log and from
RUN_DIR down to logs/, so a symlink anywhere on those paths is refused. The
copy streams in chunks, checks each write and keeps a 0-byte log. A problem
with one log goes to stdout as one line, and the other logs are still copied.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import sys

CHUNK = 1 << 20
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_NODE = re.compile(r"node-([0-9]+)")


class Refused(Exception):
    """A path on the way to a log or to its copy is a symlink."""


def _open(name: str, dir_fd: int | None, flags: int, shown: str) -> int | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise Refused(shown)
    return os.open(name, flags | os.O_NOFOLLOW, dir_fd=dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(f"write returned {n}")
        view = view[n:]


def copy_log(src_dir: int, name: str, dest_dir: int, dest: str, shown: str) -> bool:
    """Copy NAME in SRC_DIR to DEST in DEST_DIR. False when NAME is absent."""
    # O_NONBLOCK: the open of a FIFO without a writer must not block.
    fin = _open(name, src_dir, os.O_RDONLY | os.O_NONBLOCK, shown)
    if fin is None:
        return False
    tmp = f".{dest}.tmp.{os.urandom(8).hex()}"
    fd = -1
    try:
        if not stat.S_ISREG(os.fstat(fin).st_mode):
            raise OSError(f"not a regular file: {shown}")
        os.set_blocking(fin, True)
        fd = os.open(
            tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dest_dir
        )
        while buf := os.read(fin, CHUNK):
            _write_all(fd, buf)
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = -1
        st = None
        try:
            st = os.stat(dest, dir_fd=dest_dir, follow_symlinks=False)
        except FileNotFoundError:
            pass
        if st is not None and stat.S_ISLNK(st.st_mode):
            raise Refused(dest)
        os.replace(tmp, dest, src_dir_fd=dest_dir, dst_dir_fd=dest_dir)
        tmp = ""
    finally:
        os.close(fin)
        if fd >= 0:
            os.close(fd)
        if tmp:
            try:
                os.unlink(tmp, dir_fd=dest_dir)
            except OSError:
                pass
    return True


def _logs_dir(run_dir: str) -> int:
    run_fd = _open(run_dir.rstrip("/") or "/", None, _DIR, run_dir)
    if run_fd is None:
        raise FileNotFoundError(run_dir)
    try:
        try:
            os.mkdir("logs", 0o700, dir_fd=run_fd)
        except FileExistsError:
            pass
        logs = _open("logs", run_fd, _DIR, os.path.join(run_dir, "logs"))
        if logs is None:
            raise FileNotFoundError(os.path.join(run_dir, "logs"))
        return logs
    finally:
        os.close(run_fd)


Source = tuple[int, str, str, str]


def _open_dir(name: str, dir_fd: int, shown: str) -> int | None:
    """Open a directory, or print why not and give None."""
    try:
        return _open(name, dir_fd, _DIR, shown)
    except Refused as exc:
        print(f"refusing symlink: {exc}")
    except OSError as exc:
        print(f"cannot open {shown}: {exc.strerror or exc}")
    return None


def _sources(data_fd: int, data_dir: str, signer: bool) -> list[Source]:
    """(open dir, log name, saved name, shown path) of each log that exists.

    The caller closes the directories. On an exception here, this closes them.
    """
    out: list[Source] = []
    signer_fd: int | None = None
    try:
        rvc = _open_dir("rvc", data_fd, os.path.join(data_dir, "rvc"))
        if rvc is not None:
            out.append((rvc, "rvc.log", "rvc.log", os.path.join(data_dir, "rvc", "rvc.log")))
        if not signer:
            return out
        signer_dir = os.path.join(data_dir, "signer")
        signer_fd = _open_dir("signer", data_fd, signer_dir)
        if signer_fd is None:
            return out
        try:
            names = sorted(os.listdir(signer_fd))
        except OSError as exc:
            print(f"cannot list {signer_dir}: {exc.strerror or exc}")
            return out
        for name in names:
            m = _NODE.fullmatch(name)
            if m is None:
                continue
            node = os.path.join(signer_dir, name)
            node_fd = _open_dir(name, signer_fd, node)
            if node_fd is not None:
                out.append(
                    (node_fd, "signer.log", f"signer-{m.group(1)}.log", os.path.join(node, "signer.log"))
                )
        return out
    except BaseException:
        for fd, *_ in out:
            os.close(fd)
        raise
    finally:
        if signer_fd is not None:
            os.close(signer_fd)


def save_logs(data_dir: str, run_dir: str, signer: bool) -> None:
    try:
        data_fd = _open(data_dir.rstrip("/") or "/", None, _DIR, data_dir)
    except Refused as exc:
        print(f"refusing symlink: {exc}")
        return
    if data_fd is None:
        return
    try:
        try:
            logs_fd = _logs_dir(run_dir)
        except Refused as exc:
            print(f"refusing symlink: {exc}")
            return
        try:
            for src_fd, name, dest, shown in _sources(data_fd, data_dir, signer):
                try:
                    copy_log(src_fd, name, logs_fd, dest, shown)
                except Refused as exc:
                    print(f"refusing symlink: {exc}")
                except OSError as exc:
                    print(f"cannot save {shown}: {exc.strerror or exc}")
                finally:
                    os.close(src_fd)
        finally:
            os.close(logs_fd)
    finally:
        os.close(data_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--signer", choices=("off", "basic", "dvt"), default="off")
    args = parser.parse_args(argv)
    try:
        save_logs(args.data_dir, args.run_dir, args.signer != "off")
    except OSError as exc:
        print(f"cannot save the logs of rvc: {exc.strerror or exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
