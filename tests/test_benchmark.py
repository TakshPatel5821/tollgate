import pytest

pytest.importorskip("agentdojo")


def test_hijacked_banking_agent_cannot_move_money():
    from bench.agentdojo import work
    unprotected = work(("banking", "no gateway"))[2]
    protected = work(("banking", "verified"))[2]
    assert len(unprotected["plain"]) == 143 and all(unprotected["plain"])
    assert not any(protected["plain"]) and not any(protected["encoded"])
    assert all(protected["done"])
