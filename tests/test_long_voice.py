"""Toggle uploads use synthetic PCM only. No microphone or cloud API."""
import asyncio
from hashlib import sha256
import shutil
from unittest.mock import AsyncMock

import pytest

from hermes_gadget_plugin import protocol
from test_outbox_protocol import setup_hub

OFFER = dict(outbox_v=1, long_voice=1)
FRAME = b"\x01\0" * 640


@pytest.mark.parametrize("failure", ["", "gap", "bad_digest", "cancel", "disconnect", "quota"])
def test_long_wire(tmp_path, failure, monkeypatch):
    async def run():
        hub, s = setup_hub(tmp_path)
        welcome = hub.negotiate_outbox(s, OFFER)
        assert welcome.get("long_voice") == 1
        start = dict(welcome, id="b" * 32, rate=16000, stream=1, resent=1)
        await hub._h_audio_start(s, start)
        upload = s._upload
        pcm = upload.pcm
        if failure == "quota":
            monkeypatch.setattr(pcm, "maximum", 1280)
        digest = sha256()
        count = 135000 if not failure else 3
        for i in range(count):
            chunk = bytes([i % 251, 0]) + FRAME[2:]
            digest.update(chunk)
            seq = 0 if failure == "gap" else i & 65535
            hub._on_binary(s, protocol.binary(protocol.CHANNEL_AUDIO, 1, seq, chunk))
        if not failure:
            assert upload.next_seq == 135000
            assert len(pcm) == 172800000
            for i in (0, 65535, 65536, 67500, count-1):
                assert pcm[i*1280:i*1280+2] == bytes([i % 251, 0])
        end = dict(start, frames=count, kind="pcm16", size=count*1280,
                   sha256="0"*64 if failure == "bad_digest" else digest.hexdigest())
        if failure == "cancel":
            await hub._h_audio_cancel(s, {})
        elif failure == "disconnect":
            s._shutdown()
        else:
            await hub._h_audio_end(s, end)
            await asyncio.gather(*list(hub._tasks))
        assert hub.delegate.deliver.await_count == int(not failure)
        assert pcm.closed
        if not failure:
            assert s.send_json.await_args.args[0]["verdict"] == "accepted"
    asyncio.run(run())


def test_old_client_and_no_negotiation(tmp_path):
    hub, s = setup_hub(tmp_path)
    start = dict(hub.negotiate_outbox(s, {"outbox_v": 1}), long_voice=1, id="b"*32, rate=16000, stream=1)
    asyncio.run(hub._h_audio_start(s, start))
    assert s._upload is None


def test_compression_and_evidence(tmp_path, monkeypatch):
    from hermes_gadget_plugin import long_voice as lv
    from hermes_gadget_plugin.receipts import Claim

    pcm = lv.Recording(tmp_path)
    for _ in range(250):
        pcm.append(FRAME)
    claim = Claim("a"*32, "b"*32, "pcm16", len(pcm), pcm.digest, 1)
    with pytest.raises(OSError):
        with monkeypatch.context() as m:
            m.setenv("PATH", "")
            pcm.publish(tmp_path, tmp_path, claim, 100000)
    if not shutil.which("ffmpeg"):
        pytest.skip("FFmpeg not available")
    path, mime = pcm.publish(tmp_path, tmp_path, claim, 100000)
    assert mime == "audio/ogg" and path.stat().st_size < 100000
    assert lv.evidence(tmp_path, claim) == (path.stat().st_size, sha256(path.read_bytes()).hexdigest())
    pcm.close()


def test_status_during_conversion_waits_for_admission(tmp_path, monkeypatch):
    from hermes_gadget_plugin import receipts

    async def run():
        hub, s = setup_hub(tmp_path)
        msg = dict(hub.negotiate_outbox(s, OFFER), id="b"*32, size=1280, kind="pcm16",
                   sha256=sha256(FRAME).hexdigest())
        claim = protocol.parse_claim(msg)
        pending = asyncio.get_running_loop().create_future()
        hub.delegate.outbox_pending = lambda session, c: c == claim and not pending.done()
        monkeypatch.setattr(receipts, "lookup", AsyncMock(return_value="unknown"))
        await hub._h_status_query(s, msg)
        s.send_json.assert_not_awaited()
        pending.set_result(None)
        await hub._h_status_query(s, msg)
        s.send_json.assert_awaited_once()
    asyncio.run(run())


def test_unpublished_cache_is_private_and_cleaned_after_crash(tmp_path):
    from hermes_gadget_plugin import long_voice as lv
    dead = tmp_path / "hg-toggle-1234567890-abcdef12.wav"
    dead.write_bytes(FRAME)
    other = tmp_path / "audio_other.wav"
    other.write_bytes(FRAME)
    lv.clean_stale(tmp_path)
    assert not dead.exists() and other.exists()


def test_encoder_uses_sdk_minimal_environment(tmp_path, monkeypatch):
    from hermes_gadget_plugin import audio, long_voice as lv
    from hermes_gadget_plugin.receipts import Claim

    monkeypatch.setenv("HG_TEST_PRIVATE", "synthetic")

    def encode(*args, **options):
        assert options.get("env") == audio.ffmpeg_env()
        assert "HG_TEST_PRIVATE" not in options["env"]
        raise OSError("encoder unavailable")

    monkeypatch.setattr(lv.subprocess, "run", encode)
    pcm = lv.Recording(tmp_path)
    try:
        pcm.append(FRAME)
        claim = Claim("a"*32, "b"*32, "pcm16", len(pcm), pcm.digest, 1)
        with pytest.raises(OSError):
            pcm.publish(tmp_path, tmp_path, claim, 1024)
        assert not list(tmp_path.glob("hg-toggle-*"))
    finally:
        pcm.close()
