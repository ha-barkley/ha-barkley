"""The server's own memory: few glibc arenas, freed memory handed back, bounded caches."""

import subprocess
import sys
from types import SimpleNamespace

import pytest
from test_store import report

from sniff_test import memory, server
from sniff_test.store import Store


class FakeLibc:
    def __init__(self, ok=1):
        self.ok = ok
        self.calls = []

    def mallopt(self, option, value):
        self.calls.append(("mallopt", option, value))
        return self.ok

    def malloc_trim(self, pad):
        self.calls.append(("malloc_trim", pad))
        return self.ok


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv("MALLOC_ARENA_MAX", raising=False)
    monkeypatch.delenv("GLIBC_TUNABLES", raising=False)


def test_limit_arenas_asks_glibc_for_two(monkeypatch):
    libc = FakeLibc()
    monkeypatch.setattr(memory, "_libc", lambda: libc)
    assert memory.limit_arenas()
    assert libc.calls == [("mallopt", -8, 2)]


@pytest.mark.parametrize(
    ("name", "value"),
    [("MALLOC_ARENA_MAX", "4"), ("GLIBC_TUNABLES", "glibc.malloc.arena_max=4")],
)
def test_the_owners_own_limit_wins(monkeypatch, name, value):
    libc = FakeLibc()
    monkeypatch.setattr(memory, "_libc", lambda: libc)
    monkeypatch.setenv(name, value)
    assert not memory.limit_arenas()
    assert libc.calls == []


@pytest.mark.parametrize("libc", [None, SimpleNamespace()])  # not Linux; musl
def test_nothing_happens_without_glibc(monkeypatch, libc):
    monkeypatch.setattr(memory, "_libc", lambda: libc)
    assert not memory.limit_arenas()
    assert not memory.trim()


def test_a_refusal_is_not_reported_as_set(monkeypatch):
    monkeypatch.setattr(memory, "_libc", lambda: FakeLibc(ok=0))
    assert not memory.limit_arenas()


# In a process of its own: the limit can't be undone in the one running the tests.
_ARENAS = """
import ctypes, re, sys, tempfile, threading
from sniff_test import memory
if sys.argv[1] == "limit":
    assert memory.limit_arenas()
libc = ctypes.CDLL(None)
libc.malloc.restype = ctypes.c_void_p
hold, held = threading.Event(), threading.Barrier(9)
def use():
    libc.malloc(ctypes.c_size_t(5000)); held.wait(); hold.wait()
ts = [threading.Thread(target=use) for _ in range(8)]
[t.start() for t in ts]; held.wait()
libc.fopen.restype = ctypes.c_void_p
with tempfile.NamedTemporaryFile() as f:
    fp = ctypes.c_void_p(libc.fopen(f.name.encode(), b"w"))
    libc.malloc_info(0, fp); libc.fclose(fp)
    print(len(re.findall(rb"<heap nr=", f.read())))
hold.set()
"""


@pytest.mark.skipif(not hasattr(memory._libc(), "malloc_info"), reason="needs glibc")
def test_real_glibc_keeps_to_two_arenas():
    def arenas(mode):
        p = subprocess.run(
            [sys.executable, "-c", _ARENAS, mode], capture_output=True, text=True, check=True
        )
        return int(p.stdout)

    assert arenas("limit") <= 2 < arenas("default")


def test_every_job_hands_memory_back_even_a_failed_one(tmp_path, monkeypatch):
    trims = []
    monkeypatch.setattr(memory, "trim", lambda: trims.append(1) or True)

    def scan(repo, ref):
        if repo == "a/bad":
            raise RuntimeError("no")
        return report(repo=repo, ref="v1")

    w = server.Worker(
        Store(tmp_path / "s.db"), scan, memory_fn=lambda: memory.Memory("unknown", None, None)
    )
    w.submit("scan", "a/ok", None)
    w.submit("scan", "a/bad", None)
    w.wait()
    assert len(trims) == 2


def test_kept_diffs_are_bounded(tmp_path, monkeypatch):
    store = Store(tmp_path / "s.db")
    ids = [store.save(report(repo="a/x", ref=f"v{i}")) for i in range(6)]
    panel = server.Panel(store, SimpleNamespace(), None, None)
    monkeypatch.setattr(server, "_REPORTS_KEPT", 3)
    for new in ids[1:]:
        assert panel.diff(ids[0], new) is panel.diff(ids[0], new)
    assert len(panel._diffs) == 3
