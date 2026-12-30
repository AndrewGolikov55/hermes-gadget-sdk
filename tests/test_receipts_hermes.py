"""Pilot 3 feasibility gate. No profile, model, card, microphone or external STT needed.

Run with HERMES_GADGET_E2E=1 and the Python of the isolated 1.1.2 checkout.
GatewayRunner and profile persistence have process globals. Give each run a fresh process.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(os.getenv("HERMES_GADGET_E2E") != "1", reason="isolated Hermes gate")


def _run(tmp_path, mode):
    agent = Path(os.environ["HERMES_AGENT_DIR"]).resolve()
    assert subprocess.check_output(["git", "-C", agent, "rev-parse", "HEAD"], text=True).strip() == (
        "d8778557d325ba4ad5c7da02ec9717c7e7b72e66")
    env = dict(HOME=str(tmp_path), HERMES_HOME=str(tmp_path / "hermes"), PATH=os.environ["PATH"],
               GADGET_OUTBOX="1", GADGET_ALLOWED_USERS="labdevice", HERMES_GATEWAY_BUSY_ACK_ENABLED="false")
    subprocess.run([sys.executable, "-I", __file__, str(agent), mode], env=env, cwd=tmp_path,
                   check=True, timeout=90)


def test_receipt_evidence(tmp_path):
    _run(tmp_path, "evidence")


def test_restart_and_rotation(tmp_path):
    _run(tmp_path, "save")
    _run(tmp_path, "restart")


async def _probe(mode):
    from hermes_fixtures import _Ctx
    # An editable install may point at a sibling worktree even in isolated mode.
    import importlib.util
    spec = importlib.util.spec_from_file_location("hermes_gadget_plugin", ROOT / "plugin/__init__.py")
    hermes_gadget_plugin = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = hermes_gadget_plugin
    spec.loader.exec_module(hermes_gadget_plugin)
    assert Path(hermes_gadget_plugin.__file__).resolve().parent == ROOT / "plugin"
    hermes_gadget_plugin.register(_Ctx())
    from approval import clarify_gateway
    from gateway.chat_mute import set_chat_mute
    from gateway.config import PlatformConfig
    from gateway.platforms.event import MessageType
    from gateway.platforms.webhook_ingress import _principal, admit_producer
    from gateway.run import GatewayRunner
    import gateway.run
    assert Path(gateway.run.__file__).resolve().parent == Path(sys.argv[1]) / "gateway"
    from gateway.run_inbound_transcription import remember_gate_transcript, _take_gate_transcript
    from gateway.session import SessionStore
    from gateway.session_authority import initialize_session_authority
    from gateway.session_ingress_live_turn import was_consumed
    from hermes_constants import get_hermes_home
    from hermes_gadget_plugin.adapter import GadgetAdapter, cache_audio_from_bytes_async
    from hermes_gadget_plugin.hub import DeviceSession
    from hermes_gadget_plugin.audio import wav_bytes
    from hermes_gadget_plugin.receipts import classify, route_for, lookup, admit, Claim
    from hermes_gadget_plugin.hub import DeviceHub
    from hermes_gadget_plugin.store import DeviceStore
    from persistence import AuthorityRefusal
    from persistence_assembly import open_persistence, profile_scope

    notifications = []

    class ObservedGadget(GadgetAdapter):
        def resume_typing_for_chat(self, chat_id):
            notifications.append("resume")
            return super().resume_typing_for_chat(chat_id)

        async def retire_clarify_card(self, clarify_id, notice):
            notifications.append("retire")

    assert get_hermes_home().resolve() == Path.cwd() / "hermes"
    runner = GatewayRunner()
    runner.config.multiplex_profiles = False
    runner.session_store = SessionStore(sessions_dir=get_hermes_home() / "sessions", config=runner.config)
    authority = await initialize_session_authority(
        runner, profile_id="default", instance_id=mode, persistence=open_persistence(profile_scope()))
    adapter = ObservedGadget(PlatformConfig(enabled=True, extra={"host": "127.0.0.1", "port": 0}))
    runner.adapters[adapter.platform] = adapter
    runner._wire_adapter_handlers(adapter)
    authority._schedule = lambda ref: None  # Hold execution after the real commit.
    adapter._store = DeviceStore(get_hermes_home() / "lab")
    if mode != "restart":
        adapter._store.enroll("labdevice", os.urandom(32))
        adapter._store.confirm("labdevice")
    adapter._hub = DeviceHub(adapter._store, adapter)
    session = DeviceSession(adapter.hub, None, {"device_id": "labdevice"})
    adapter.hub.sessions[session.device_id] = session
    session.paired = True
    session.outbox_route = route_for(adapter, session)
    assert session.outbox_route

    def claim(label, body, kind="text"):
        return Claim(session.outbox_route, hashlib.sha256(label.encode()).hexdigest()[:32],
                     kind, len(body) - (44 if kind == "pcm16" else 0), hashlib.sha256(body).hexdigest())

    def event(label, text="1", device=session, **fields):
        source = adapter._event(device, label, text, **fields)
        source.message_id = claim(label, b"").request_id
        return source

    def rows(e):
        return authority.persistence.admissions.match(
            principal_id=_principal(e.source), request_id=e.message_id, include_retired=True)

    key = runner._session_key_for_source(event("key").source)
    wav = wav_bytes(b"\x10\x00" * 16000, 16000)
    from hermes_gadget_plugin.long_voice import Recording
    extended = Claim(session.outbox_route, claim("extended", b"").id, "pcm16",
                     len(wav)-44, hashlib.sha256(wav[44:]).hexdigest(), 1)
    try:
        if mode == "restart":
            assert await lookup(session, extended) == "accepted"
            e = event("voice")
            # Same authorized transport, fresh process and a different internal session.
            rotated = runner.session_store.reset_session(key)
            assert rotated is not None
            stored = rows(e)
            assert len(stored) == 1 and stored[0].target_session_id != rotated.session_id
            assert classify(stored, "wav", wav) == "accepted"
            assert await lookup(session, claim("voice", wav, "pcm16")) == "accepted"
            assert await lookup(session, claim("answer", b"1")) == "unknown"
            assert await lookup(session, claim("queued_answer", b"1")) == "unknown"
            assert classify(stored, "wav", wav[:-1] + b"\x01") == "conflict"
            assert not was_consumed(event("answer"))
            assert classify(rows(event("answer")), "text", b"1") == "unknown"
            return

        e = event("text", "Проверка")
        assert await admit(adapter, session, e, claim("text", e.text.encode())) == "accepted"
        assert await lookup(session, claim("text", b"changed")) == "conflict"
        assert classify(rows(e), "text", e.text.encode()) == "accepted"
        assert classify(rows(e), "text", b"changed") == "conflict"
        other = DeviceSession(adapter.hub, None, {"device_id": "unauthorized"})
        with pytest.raises(AuthorityRefusal) as denied:
            await admit_producer(adapter, event("denied", device=other))
        assert denied.value.reason == "permission_denied"

        path = await cache_audio_from_bytes_async(wav, ".wav")
        remember_gate_transcript(path, "synthetic transcript")
        e = event("voice", "", message_type=MessageType.VOICE, media_urls=[path], media_types=["audio/wav"])
        assert await admit_producer(adapter, e) is not None
        assert classify(rows(e), "wav", wav) == "accepted"
        media = rows(e)[0].payload["native_text_v1"]["media"][0]
        assert _take_gate_transcript(media["path"]) == "synthetic transcript"
        assert _take_gate_transcript(path) is None

        # The overlay supplies a transcript once. A repeated body for the
        # same durable ID must not consume the stream or invoke STT again.
        from unittest.mock import AsyncMock, Mock, patch
        import hermes_gadget_plugin.adapter as adapter_module
        clip = SimpleNamespace(cancelled=False, result=AsyncMock(return_value="streamed"))
        overlay = SimpleNamespace(options=lambda *_: {"live_clip": clip})
        live_claim = claim("live", wav, "pcm16")
        with patch.object(adapter_module, "outbox_stt", overlay):
            for _ in range(2):
                assert await adapter.deliver(session, live_claim, wav, upload=SimpleNamespace(resent=False)) == "accepted"
        overlay.begin, overlay.cancel = Mock(), Mock()
        with patch.object(adapter_module, "outbox_stt", overlay):
            await adapter.hub._h_audio_start(session, dict(outbox_v=1, route=live_claim.route,
                id=live_claim.id, stream=1, format="pcm16", rate=16000))
            overlay.begin.assert_not_called()
            await adapter.hub._h_audio_start(session, dict(outbox_v=1, route=live_claim.route,
                id="e"*32, stream=2, format="pcm16", rate=16000))
            overlay.begin.assert_called_once()
        clip.result.assert_awaited_once()
        live_rows = rows(event("live"))
        assert len(live_rows) == 1
        assert _take_gate_transcript(live_rows[0].payload["native_text_v1"]["media"][0]["path"]) == "streamed"

        pcm = Recording(adapter._store.path.parent)
        for offset in range(44, len(wav), 1280):
            pcm.append(wav[offset:offset+1280])
        try:
            import shutil
            # Force conversion with a tiny synthetic clip when FFmpeg is available.
            limit = 24000 if shutil.which("ffmpeg") else 128 << 20
            with patch("gateway.platforms.base.get_inbound_media_max_bytes", return_value=limit):
                for _ in range(2):
                    assert await adapter.deliver(session, extended, pcm) == "accepted"
            from gateway.platforms.base import get_audio_cache_dir
            assert not list(Path(get_audio_cache_dir()).glob("hg-toggle-*"))
            stored = rows(event("extended"))
            assert len(stored) == 1
            assert stored[0].payload["native_text_v1"]["media"][0]["size"] <= limit
        finally:
            pcm.close()

        async def observe(label, body="1"):
            notifications.clear()
            e = event(label, body)
            result = await admit_producer(adapter, e)
            return (result, was_consumed(e), len(rows(e)), e._gateway_accepted,
                    getattr(e, "_consumer_reply", None), tuple(notifications))

        clarify_gateway.register("open", key, "choose", ["one", "two"])
        answer = await observe("answer")
        assert clarify_gateway.wait_for_response("open", 0.1) == "one"
        clarify_gateway.register("queued", key, "choose", ["one", "two"])
        assert await adapter.deliver(session, claim("queued_answer", b"1"), b"1") == "unknown"
        assert clarify_gateway.wait_for_response("queued", 0.1) == "one"
        if mode == "save":
            assert answer[1] and answer[2] == 0
            return

        pending = clarify_gateway.register("invalid", key, "choose", ["one", "two"])
        invalid = await observe("invalid", "3")
        assert pending.response is None and clarify_gateway.has_pending(key)
        assert clarify_gateway.wait_for_response("invalid", 0.01) is None
        assert (await observe("expired"))[2] == 1

        delivered = []
        runner._session_state(key).turn.agent = SimpleNamespace(steer=lambda text: delivered.append(text) or True)
        runner._busy_input_mode = "queue"
        queued = await observe("queued")
        assert queued[0] is not None and queued[1:4] == (False, 1, True)
        runner._busy_input_mode = "steer"
        steering = await observe("steer")
        assert len(delivered) == 1
        set_chat_mute(runner._voice_key_for_source(e.source))
        muted = await observe("mute")
        assert len(delivered) == 1
        assert answer[:5] == invalid[:5] == steering[:5] == muted[:5] == (None, True, 0, False, None)
        assert answer[5] == ("resume", "retire")  # UI effects, no message receipt
        assert steering == muted == invalid
        for label in ("invalid", "steer", "mute", "answer"):
            assert await lookup(session, claim(label, b"1")) == "unknown"
        assert await admit(adapter, session, event("ignored"), claim("ignored", b"1")) == "unknown"
        session.paired = False
        assert await lookup(session, claim("voice", wav, "pcm16")) == "blocked"
        # A successful reproduction is a failed capability gate, not a delivery test.
        print("Pilot 3 receipt gate BLOCKED: steer and mute have the same admission evidence")
    finally:
        clarify_gateway.clear_session(key)
        authority.persistence.close()


if __name__ == "__main__":
    sys.path[:0] = [sys.argv[1], str(ROOT / "tests")]
    asyncio.run(_probe(sys.argv[2]))
