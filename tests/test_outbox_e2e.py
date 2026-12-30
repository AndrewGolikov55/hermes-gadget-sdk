"""Pilot 3: real gateway, synthetic card, loopback model/speech and actual wire IDs."""
import json
import threading

import pytest

from fakes import fake_openai
from test_gateway_e2e import _hermes, gateway, pytestmark
from test_receipts_hermes import _run


@pytest.fixture
def paired(tmp_path, monkeypatch, request, make_sim):
    # Busy notices are gateway-generated replies, independent of the model gate.
    monkeypatch.setenv("HERMES_GATEWAY_BUSY_ACK_ENABLED", "false")
    monkeypatch.setenv("GADGET_OUTBOX", "1")
    monkeypatch.setattr(fake_openai.Handler, "requests_log", [])
    monkeypatch.setenv("HG_TEST_OUTBOX_DIR", str(tmp_path))
    gw = request.getfixturevalue("gateway")
    sim = make_sim(gw["url"], name="Pilot 3")
    assert sim.wait_for(lambda: sim.status().get("pairing_code"), timeout=45)
    assert _hermes(gw["home"], "pairing", "approve", "gadget", sim.status()["pairing_code"]).returncode == 0
    assert sim.wait_screen("ready", timeout=30)
    # Pair approval does not negotiate capabilities. Force a fresh authenticated welcome.
    sim.set_network(False)
    sim.run_for(.3)
    sim.set_network(True)
    assert sim.wait_for(lambda: (sim.last_received("welcome") or {}).get("outbox_v") == 1, timeout=12)
    sim.run_for(.2)
    sim.sent.clear()
    sim.received.clear()
    return sim, gw


def test_five_before_first_reply(paired, monkeypatch):
    sim, _ = paired
    gate = threading.Event()
    original = fake_openai.Handler._chat

    def wait_for_gate(self, body):
        gate.wait(25)
        return original(self, body)

    monkeypatch.setattr(fake_openai.Handler, "_chat", wait_for_gate)
    try:
        sim.set_network(False)
        sim.speak_pcm(b"\x10\x00" * 16000)
        sim.run_for(1.6)
        texts = [f"тест {i}" for i in range(4)]
        for text in texts:
            sim.type_text(text)
        assert not any(m["type"] == "text" for m in sim.sent)
        sim.set_network(True)
        receipts = lambda: [m for m in sim.received if m["type"] == "outbox.receipt"]
        assert sim.wait_for(lambda: len(receipts()) == 5, timeout=18), [m["verdict"] for m in receipts()]
        sent = [m for m in sim.sent if m["type"] in ("audio.end", "text")]
        assert sent[0]["type"] == "audio.end"
        assert [m["text"] for m in sent[1:]] == texts
        assert [m["id"] for m in receipts() if m["verdict"] == "accepted"] == [m["id"] for m in sent]
        assert not sim.last_received("reply") and not sim.last_received("reply.delta")
    finally:
        gate.set()


def test_lost_ack_after_voice_commit(paired, monkeypatch):
    sim, gw = paired
    forward = sim.device.transport_text
    lost = []

    def lose_first(data):
        msg = json.loads(data)
        if msg["type"] == "outbox.receipt" and not lost:
            lost.append(msg)
            return
        forward(data)

    monkeypatch.setattr(sim.device, "transport_text", lose_first)
    sim.set_network(False)
    sim.speak_pcm(b"\\x10\\x00" * 16000)
    sim.run_for(1.6)
    sim.set_network(True)
    assert sim.wait_for(lambda: lost, timeout=15)
    assert lost[0]["verdict"] == "accepted"
    assert sim.wait_for(lambda: sim.last_received("turn.end"), timeout=35)
    chats = [r for r in gw["api"] if r["path"].endswith("/chat/completions")]
    assert chats
    sim.set_network(False)
    gw["restart"]()
    sim.run_for(.3)
    sim.set_network(True)
    assert sim.wait_for(lambda: sum(m["type"] == "outbox.receipt" for m in sim.received) == 2, timeout=18)
    assert sim.last_received("outbox.receipt")["verdict"] == "accepted"
    assert [m["type"] for m in sim.sent if m.get("id") == lost[0]["id"]] == [
        "audio.start", "audio.end", "outbox.status"]
    sim.run_for(1)
    assert [r for r in gw["api"] if r["path"].endswith("/chat/completions")] == chats
    assert sum(r["path"].endswith("/audio/transcriptions") for r in gw["api"]) == 1


def test_clarify_then_restart(tmp_path):
    # Real clarify consumer and a process restart with the same admissions store.
    _run(tmp_path, "save")
    _run(tmp_path, "restart")


def test_toggle_disconnect_mid_capture(paired):
    """The agent receives a single complete file after a live stream is interrupted."""
    sim, gw = paired
    assert sim.console("set talk_mode toggle") == "@ok talk_mode"
    sim.mic.inject(b"\x10\x00" * 64000)
    sim.tap("talk")
    sim.run_for(.6)
    first = [m for m in sim.sent if m["type"] == "audio.start"]
    assert len(first) == 1 and first[0]["long_voice"] == 1
    sim.set_network(False)
    sim.run_for(1.1)
    sim.set_network(True)
    assert sim.wait_for(lambda: sim.device.screen() == "listening" and sim.status()["phase"] == "online", timeout=12)
    assert not any(m["type"] == "audio.end" for m in sim.sent)
    sim.tap("talk")
    assert sim.wait_for(lambda: sim.last_received("outbox.receipt"), timeout=20)
    receipt = sim.last_received("outbox.receipt")
    assert receipt["verdict"] == "accepted" and receipt["id"] == first[0]["id"]
    assert receipt["size"] > 32000
    sent = [m for m in sim.sent if m.get("id") == receipt["id"]]
    assert [m["type"] for m in sent] == ["audio.start", "audio.start", "audio.end"]
    assert sent[1]["resent"] == 1
    assert sim.wait_for(lambda: sim.last_received("turn.end"), timeout=35)
    assert sum(r["path"].endswith("/audio/transcriptions") for r in gw["api"]) == 1


@pytest.mark.parametrize("stream_text", [False, True])
def test_whole_speech_after_hold_and_toggle(monkeypatch, request, stream_text):
    """A non-streaming speaker should get one spoken reply in either capture mode."""
    import test_gateway_e2e as setup

    config = setup.CONFIG if stream_text else setup.CONFIG.replace("streaming:\n  enabled: true", "streaming:\n  enabled: false")
    config = config.replace("      unauthorized_dm_behavior: pair",
                            "      unauthorized_dm_behavior: pair\n      stream_speech: false")
    monkeypatch.setattr(setup, "CONFIG", config)
    sim, gw = request.getfixturevalue("paired")
    for count, mode in enumerate(("hold", "toggle"), start=1):
        sim.received.clear()
        assert sim.console("set talk_mode " + mode) == "@ok talk_mode"
        pcm = b"\x10\x00" * 16000
        if mode == "hold":
            sim.speak_pcm(pcm)
        else:
            sim.mic.inject(pcm)
            sim.tap("talk")
            sim.run_for(1)
            sim.tap("talk")
        assert sim.wait_for(lambda: sim.last_received("turn.end"), timeout=45)
        assert sim.wait_for(lambda: sim.last_received("audio.end"), timeout=8), mode
        types = [m["type"] for m in sim.received]
        assert types.count("audio.start") == 1, (mode, types)
        assert types.count("audio.end") == 1
        assert sum(r["path"].endswith("/audio/speech") for r in gw["api"]) == count
