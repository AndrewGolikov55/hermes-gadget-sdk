import asyncio
from hashlib import sha256
from unittest.mock import AsyncMock

import pytest

from hermes_gadget_plugin import audio, protocol
from hermes_gadget_plugin.hub import DeviceHub, DeviceSession, HubDelegate
from hermes_gadget_plugin.store import DeviceStore


def setup_hub(tmp_path):
    delegate = HubDelegate()
    delegate.outbox_route = lambda s: "a" * 32 if s.paired else ""
    delegate.deliver = AsyncMock(return_value="accepted")
    hub = DeviceHub(DeviceStore(tmp_path), delegate)
    session = DeviceSession(hub, None, {"device_id": "test"})
    hub.sessions["test"] = session
    session.send_json = AsyncMock()
    session.paired = True
    return hub, session


def test_negotiation_and_auth(tmp_path):
    hub, s = setup_hub(tmp_path)
    assert not hub.negotiate_outbox(s, {})
    s.paired = False
    assert not hub.negotiate_outbox(s, {"outbox_v": 1})
    s.paired = True
    assert hub.negotiate_outbox(s, {"outbox_v": 1}) == {"outbox_v": 1, "route": "a" * 32}
    for invalid in ({}, {"size": True}, {"size": 1920001}, {"id": "short"}, {"kind": "command"}):
        with pytest.raises(ValueError):
            protocol.parse_claim(invalid)


@pytest.mark.parametrize("case", ["valid", "gap", "duplicate", "partial", "bad_hash", "cancel", "no_end",
                                   "stale", "truncated", "wrong_id", "missing_version", "wrong_stream"])
def test_complete_audio_only(tmp_path, case):
    async def run():
        hub, s = setup_hub(tmp_path)
        start = dict(hub.negotiate_outbox(s, {"outbox_v": 1}), stream=2, rate=16000, id="b" * 32, resent=1)
        await hub._h_audio_start(s, start)
        pcm = b"\x01\x00" * 6400
        for i in range(10):
            seq = 42 if case == "gap" and i == 3 else i
            frame = protocol.binary(protocol.CHANNEL_AUDIO, 2, seq, pcm[i*1280:(i+1)*1280])
            hub._on_binary(s, frame)
            if i == 1 and case == "duplicate":
                hub._on_binary(s, frame)
        end = dict(start, frames=10, kind="pcm16", size=len(pcm), sha256=sha256(audio.wav_bytes(pcm, 16000)).hexdigest())
        if case == "partial":
            end["size"] -= 2
        if case == "bad_hash":
            end["sha256"] = "c" * 64
        if case == "stale":
            s.paired = False
        if case == "truncated":
            s._upload.truncated = True
        if case == "wrong_id":
            end["id"] = "d" * 32
        if case == "missing_version":
            end.pop("outbox_v")
        if case == "wrong_stream":
            end["stream"] = 99
        if case == "cancel":
            await hub._h_audio_cancel(s, {})
        if case != "no_end":
            await hub._h_audio_end(s, end)
        await asyncio.sleep(0)
        assert hub.delegate.deliver.await_count == int(case == "valid")
        if case == "valid":
            assert s.send_json.await_args.args[0]["verdict"] == "accepted"
    asyncio.run(run())
