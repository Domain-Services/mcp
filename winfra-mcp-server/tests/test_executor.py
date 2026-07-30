

def test_non_terminating_ps_error_is_not_silently_dropped(monkeypatch):
    """Verified live on Server 2022: Get-DfsnRoot against a missing path leaves
    ps.had_errors False while streams.error holds the real reason, so _invoke's
    had_errors-only guard turned every missing object into an empty success.
    Affected every run_cmdlet/run_script tool, not just DFS."""
    import pytest

    from app.remoting import executor
    from app.remoting.errors import ErrorCode, RemotingError

    class FakeStreams:
        def __init__(self, errors):
            self.error = errors

    class FakePS:
        def __init__(self, pool):
            self.had_errors = False          # the trap: False despite real errors
            self.streams = FakeStreams(["The requested object could not be found."])
            self._out = []

        def invoke(self):
            return self._out

    class FakePool:
        def __init__(self, wsman):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class FakeWSMan(FakePool):
        def __init__(self, *a, **k):
            pass

    monkeypatch.setattr(executor, "_validate_target", lambda s: None)
    import sys
    import types
    ps_mod = types.ModuleType("pypsrp.powershell")
    ps_mod.PowerShell, ps_mod.RunspacePool = FakePS, FakePool
    ws_mod = types.ModuleType("pypsrp.wsman")
    ws_mod.WSMan = FakeWSMan
    monkeypatch.setitem(sys.modules, "pypsrp.powershell", ps_mod)
    monkeypatch.setitem(sys.modules, "pypsrp.wsman", ws_mod)

    with pytest.raises(RemotingError) as caught:
        executor._invoke("dc1.corp.local", lambda ps: None)
    # and it must classify as NotFound, not a generic RemotingFailure
    assert caught.value.code == ErrorCode.NOT_FOUND

    # Partial success must still be returned, not raised: rows present alongside
    # a per-item error is a fan-out result, and raising would discard good data.
    class FakePSWithRows(FakePS):
        def __init__(self, pool):
            super().__init__(pool)
            self._out = ["row1"]

    ps_mod.PowerShell = FakePSWithRows
    assert executor._invoke("dc1.corp.local", lambda ps: None) == ["row1"]
