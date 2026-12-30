"""GUI startup cannot mutate the shared reflector, even when it is missing."""
import asyncio
import logging

import pytest

from app.services import realnet_bgp


@pytest.mark.parametrize("running", [True, False])
def test_startup_only_observes_reflector(monkeypatch, caplog, running):
    calls = []

    def observe():
        calls.append("observe")
        return {"running": running, "container": "dnlab-realnet-rr", "image": "test-image"}

    def reconcile():
        pytest.fail("GUI startup must not reconcile shared infrastructure")

    async def inline(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(realnet_bgp, "route_reflector_status", observe)
    monkeypatch.setattr(realnet_bgp, "ensure_route_reflector_from_hosts", reconcile)
    monkeypatch.setattr(asyncio, "to_thread", inline)
    with caplog.at_level(logging.INFO, logger=realnet_bgp.__name__):
        asyncio.run(realnet_bgp.observe_route_reflector_on_startup())
    assert calls == ["observe"]
    if running:
        assert "routing readiness not inferred" in caplog.text
    else:
        assert "explicit infrastructure recovery required" in caplog.text


def test_failed_observation_never_falls_back_to_reconcile(monkeypatch, caplog):
    def unavailable():
        raise OSError("synthetic observation unavailable")

    def reconcile():
        pytest.fail("observation failure must not authorize reconciliation")

    async def inline(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(realnet_bgp, "route_reflector_status", unavailable)
    monkeypatch.setattr(realnet_bgp, "ensure_route_reflector_from_hosts", reconcile)
    monkeypatch.setattr(asyncio, "to_thread", inline)
    with caplog.at_level(logging.WARNING, logger=realnet_bgp.__name__):
        asyncio.run(realnet_bgp.observe_route_reflector_on_startup())
    assert "startup observation failed" in caplog.text
