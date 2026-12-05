"""Unit tests of scripts/devnet_save_logs.py: chunked reads and checked writes."""

from __future__ import annotations

import os
import threading
from pathlib import Path

import devnet_save_logs as dsl
import pytest


def _tree(tmp_path: Path, body: bytes) -> tuple[Path, Path]:
    data = tmp_path / "data"
    (data / "rvc").mkdir(parents=True)
    (data / "rvc" / "rvc.log").write_bytes(body)
    run = tmp_path / "run"
    run.mkdir()
    return data, run


def test_save_logs_reads_in_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data, run = _tree(tmp_path, b"0123456789abcdef")
    sizes: list[int] = []
    blocking: list[bool] = []
    real_read = os.read

    def read(fd: int, n: int) -> bytes:
        sizes.append(n)
        blocking.append(os.get_blocking(fd))
        return real_read(fd, n)

    monkeypatch.setattr(dsl, "CHUNK", 5)
    monkeypatch.setattr(dsl.os, "read", read)
    dsl.save_logs(str(data), str(run), signer=False)
    assert (run / "logs" / "rvc.log").read_bytes() == b"0123456789abcdef"
    assert sizes == [5] * 5
    assert all(blocking)


def test_save_logs_finishes_a_short_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    data, run = _tree(tmp_path, b"a log line that needs many short writes\n")
    real_write = os.write

    def short_write(fd: int, buf) -> int:
        return real_write(fd, bytes(buf[:3]))

    monkeypatch.setattr(dsl.os, "write", short_write)
    dsl.save_logs(str(data), str(run), signer=False)
    saved = run / "logs" / "rvc.log"
    assert saved.read_bytes() == b"a log line that needs many short writes\n"


def test_save_logs_reports_a_write_that_makes_no_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    data, run = _tree(tmp_path, b"line\n")
    calls = []

    def no_progress(fd: int, buf) -> int:
        calls.append(len(buf))
        assert len(calls) == 1, "write retried after it returned 0"
        return 0

    monkeypatch.setattr(dsl.os, "write", no_progress)
    dsl.save_logs(str(data), str(run), signer=False)
    out = capsys.readouterr().out
    assert out.startswith(f"cannot save {data / 'rvc' / 'rvc.log'}")
    assert list((run / "logs").iterdir()) == []


def _open_fds() -> set[str]:
    return set(os.listdir("/dev/fd"))


@pytest.mark.parametrize("broken", ["signer_is_file", "node_is_file", "node_unreadable"])
def test_save_logs_skips_a_bad_signer_dir_and_closes_its_fds(
    tmp_path: Path, broken: str, capsys: pytest.CaptureFixture[str]
):
    data, run = _tree(tmp_path, b"rvc\n")
    signer = data / "signer"
    for i in (1, 2):
        (signer / f"node-{i}").mkdir(parents=True)
        (signer / f"node-{i}" / "signer.log").write_bytes(f"signer {i}\n".encode())
    if broken == "signer_is_file":
        for i in (1, 2):
            (signer / f"node-{i}" / "signer.log").unlink()
            (signer / f"node-{i}").rmdir()
        signer.rmdir()
        signer.write_bytes(b"")
    elif broken == "node_is_file":
        (signer / "node-1" / "signer.log").unlink()
        (signer / "node-1").rmdir()
        (signer / "node-1").write_bytes(b"")
    else:
        (signer / "node-1").chmod(0)
    before = _open_fds()
    try:
        dsl.main(["--data-dir", str(data), "--run-dir", str(run), "--signer", "dvt"])
    finally:
        if broken == "node_unreadable":
            (signer / "node-1").chmod(0o700)
    assert _open_fds() == before
    out = capsys.readouterr().out
    assert out.startswith("cannot open "), out
    logs = run / "logs"
    assert (logs / "rvc.log").read_bytes() == b"rvc\n"
    assert not (logs / "signer-1.log").exists()
    if broken == "signer_is_file":
        assert not (logs / "signer-2.log").exists()
    else:
        assert (logs / "signer-2.log").read_bytes() == b"signer 2\n"


def test_save_logs_refuses_a_fifo_without_blocking(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    data, run = _tree(tmp_path, b"")
    fifo = data / "rvc" / "rvc.log"
    fifo.unlink()
    os.mkfifo(fifo)
    worker = threading.Thread(
        target=dsl.save_logs, args=(str(data), str(run), False), daemon=True
    )
    worker.start()
    worker.join(10)
    blocked = worker.is_alive()
    if blocked:
        # Give the blocked open a writer, so that the thread can end.
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        worker.join(10)
    assert not blocked, "the open of a FIFO blocked"
    assert "not a regular file" in capsys.readouterr().out
    assert list((run / "logs").iterdir()) == []


def test_save_logs_closes_the_open_dirs_on_an_unexpected_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    data, run = _tree(tmp_path, b"rvc\n")
    for i in (1, 2):
        (data / "signer" / f"node-{i}").mkdir(parents=True)
    real_open_dir = dsl._open_dir

    def open_dir(name: str, dir_fd: int, shown: str):
        if name == "node-2":
            raise RuntimeError("unexpected")
        return real_open_dir(name, dir_fd, shown)

    monkeypatch.setattr(dsl, "_open_dir", open_dir)
    before = _open_fds()
    with pytest.raises(RuntimeError):
        dsl.save_logs(str(data), str(run), signer=True)
    assert _open_fds() == before


def test_save_logs_reports_a_signer_dir_it_cannot_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    data, run = _tree(tmp_path, b"rvc\n")
    (data / "signer" / "node-1").mkdir(parents=True)

    real_listdir = os.listdir

    def listdir(path):
        if isinstance(path, int):
            raise PermissionError(13, "Permission denied")
        return real_listdir(path)

    monkeypatch.setattr(dsl.os, "listdir", listdir)
    before = _open_fds()
    dsl.main(["--data-dir", str(data), "--run-dir", str(run), "--signer", "basic"])
    assert _open_fds() == before
    assert capsys.readouterr().out == f"cannot list {data / 'signer'}: Permission denied\n"
    assert (run / "logs" / "rvc.log").read_bytes() == b"rvc\n"
