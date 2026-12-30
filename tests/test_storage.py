"""Storage v1 over loopback WebSocket, with synthetic Hermes authorization and files."""
import asyncio
import base64
import hashlib
import json
import secrets
import sys
import time
from types import SimpleNamespace

import pytest
from websockets.sync.client import connect

from hermes_gadget_plugin import protocol, storage, tools
from hermes_gadget_plugin.desk import Desk

NAMES = ["storage." + n for n in "status list stat read write append mkdir move copy delete find checksum".split()]
CAPS = dict(v=1, actions=NAMES, upload=True, download=True, block=4096)
EMPTY = hashlib.sha256(b"").hexdigest()


def test_contract():
    assert sorted(storage.ACTIONS) == sorted(NAMES)
    assert storage.negotiate(CAPS) == {"v": 1, "block": 4096}
    for bad in (None, {}, dict(CAPS, v=True), dict(CAPS, block=0), dict(CAPS, actions=["storage.shell"])):
        assert storage.negotiate(bad) is None
    for name, args in (
        ("status", {"path": "/"}), ("read", {"path": "/a", "offset": "18446744073709551616"}),
        ("list", {"path": "/", "limit": 33}), ("delete", {"path": "/a", "recursive": 1}),
        ("write", {"path": "/a", "text": "я" * 1025}), ("stat", {"path": "/../host"}),
        ("copy", {"source": "/a", "destination": "/b\\foo"}),
    ):
        with pytest.raises(ValueError):
            storage.validate("storage." + name, args)
    storage.validate("storage.write", {"path": "/Привет", "text": "я" * 1024})
    assert protocol.parse_binary(protocol.binary(5, 1, 65536, b"x")).seq == 0


def test_desk_bounds(tmp_path):
    desk = Desk(tmp_path)
    args = {"path": "/x", "text": ""}
    args["text"] = "x" * (2000 - len(json.dumps(args)))
    device = "hg-" + "a" * 16
    desk.post(device, "action", action="storage.write", args=args)
    with pytest.raises(ValueError):
        desk.post(device, "action", action="storage.write", args=dict(args, text=args["text"] + "x"))
    assert len(desk.pending()) == 1


def wait_until(check):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.005)
    raise AssertionError("timed out")


def send(ws, kind, **fields):
    ws.send(json.dumps(dict(type=kind, **fields)))


def recv(ws, kind):
    raw = ws.recv(timeout=3)
    msg = json.loads(raw)
    assert msg["type"] == kind, msg
    return msg


@pytest.fixture
def lab(devserver, monkeypatch, tmp_path, loop_thread):
    hub, brain, url = devserver()
    cache = tmp_path / "cache"
    cache.mkdir()
    source = tmp_path / "input"
    key = secrets.token_bytes(32)
    device = protocol.device_id_for_key(key)
    env = dict(PROFILE="default", ACTOR_ID="one", CHAT_ID="topic", CHAT_TYPE="group",
               PLATFORM="telegram", THREAD_ID="42", KEY="turn")
    actor = SimpleNamespace(generation="first", revoked=set())

    def authorize(session, caller):
        if caller.get("actor_id") in actor.revoked:
            return None
        return actor.generation

    def lookup(name):
        return env.get(name.removeprefix("HERMES_SESSION_"), "")

    def validate(path, session_key):
        assert session_key == "turn"
        return path if path == str(source) else None

    context = SimpleNamespace(bound_session_env=lookup, get_session_env=lookup)
    base = SimpleNamespace(get_document_cache_dir=lambda: cache, validate_media_delivery_path=validate)
    monkeypatch.setitem(sys.modules, "gateway.session_context", context)
    monkeypatch.setitem(sys.modules, "gateway.platforms", SimpleNamespace(base=base))
    monkeypatch.setitem(sys.modules, "gateway.platforms.base", base)
    monkeypatch.setattr(tools, "_adapter", lambda: SimpleNamespace(hub=hub, loop=hub.loop, _device_id=lambda device: device))
    hub.storage_jobs = storage.Jobs(tmp_path, authorize)
    connections = []

    def open_device(caps=CAPS, identity=key):
        ws = connect(url, subprotocols=[protocol.SUBPROTOCOL])
        connections.append(ws)
        name = protocol.device_id_for_key(identity)
        send(ws, "hello", proto=1, device_id=name, actions=[{"name": f"action.{i}"} for i in range(14)],
             caps={"storage": caps})
        challenge = recv(ws, "challenge")
        if challenge["enrolled"]:
            send(ws, "auth", mac=protocol.auth_mac(identity, name, challenge["nonce"]))
        else:
            send(ws, "auth", key=base64.b64encode(identity).decode())
        welcome = recv(ws, "welcome")
        assert welcome.get("storage") == storage.negotiate(caps)
        wait_until(lambda: hub.get(name).welcomed)
        return ws

    def call(operation="status", direction="upload", **args):
        method = tools.gadget_upload if direction == "upload" else tools.gadget_download
        return json.loads(method(dict(operation=operation, **args)))

    def poll(job, state, direction="upload"):
        def check():
            response = call(job=job, direction=direction)
            if response.get("result", {}).get("state") == state:
                return response["result"]
        return wait_until(check)

    yield SimpleNamespace(**locals())
    for ws in connections:
        ws.close()


def begin(lab, ws, data, direction="upload"):
    lab.source.write_bytes(data)
    args = {"source": str(lab.source)} if direction == "upload" else {}
    started = lab.call("start", direction, path="/тест.bin", **args)
    assert started["success"], started
    job = started["result"]["job"]
    opened = recv(ws, "storage.open")
    assert opened["job"] == job and opened["direction"] == direction
    assert opened["offset"] == "0" and opened["prefix"] == EMPTY and opened["card"] == ""
    meta = dict(size=str(len(data)), sha256=hashlib.sha256(data).hexdigest())
    if direction == "upload":
        assert meta.items() <= opened.items()
    send(ws, "storage.ready", job=job, stream=opened["stream"], card="card", offset="0", **meta)
    return job, opened["stream"], meta


@pytest.mark.parametrize("size", [0, 1, 4095, 4096, 4097])
@pytest.mark.parametrize("direction", ["upload", "download"])
def test_bytes(lab, size, direction):
    ws = lab.open_device()
    actions = json.loads(tools.gadget_devices({}))["connected"][0]["actions"]
    assert len(actions) == 26
    assert all(a["params"]["additionalProperties"] is False for a in actions[14:])
    data = secrets.token_bytes(size)
    job, stream, meta = begin(lab, ws, data, direction)
    for seq, offset in enumerate(range(0, size, 4096)):
        block = data[offset:offset + 4096]
        frame = protocol.binary(5, stream, seq, block)
        if direction == "upload":
            assert ws.recv(timeout=3) == frame
            send(ws, "storage.ack", job=job, stream=stream, offset=str(offset + len(block)))
        else:
            assert recv(ws, "storage.ack")["offset"] == str(offset)
            ws.send(frame)
    assert meta.items() <= recv(ws, "storage.finish").items()
    assert not list(lab.cache.iterdir())
    send(ws, "storage.done", job=job, ok=True, result=meta)
    result = lab.poll(job, "done", direction)
    assert result["result"] == meta
    assert lab.call()["result"] == {}
    assert not lab.hub.storage_jobs.part(lab.hub.storage_jobs.jobs[job]).exists()
    if direction == "download":
        cached, = lab.cache.iterdir()
        assert result["path"] == str(cached) and cached.read_bytes() == data
        assert cached.stat().st_mode & 0o777 == 0o600
        assert "path" not in lab.call(job=job)["result"]


def test_reconnect_and_final_ack(lab):
    ws = lab.open_device()
    data = b"a" * 4097
    job, stream, meta = begin(lab, ws, data)
    lab.source.unlink()
    assert ws.recv(timeout=3)[4:] == data[:4096]
    send(ws, "storage.ack", job=job, stream=stream, offset="4096")
    assert ws.recv(timeout=3)[4:] == data[-1:]
    ws.close()
    wait_until(lambda: not lab.hub.get(lab.device))
    assert not lab.call(job=job)["success"]
    lab.hub.storage_jobs = storage.Jobs(lab.tmp_path, lab.authorize)
    ws = lab.open_device()
    opened = recv(ws, "storage.open")
    assert opened["offset"] == "4096" and opened["prefix"] == hashlib.sha256(data[:4096]).hexdigest()
    assert opened["card"] == "card" and opened["job"] == job
    stream = opened["stream"]
    send(ws, "storage.ready", job=job, stream=stream, card="card", offset="4096", **meta)
    assert ws.recv(timeout=3) == protocol.binary(5, stream, 0, data[-1:])
    send(ws, "storage.ack", job=job, stream=stream, offset="4097")
    recv(ws, "storage.finish")
    ws.close()
    wait_until(lambda: not lab.hub.get(lab.device))
    ws = lab.open_device()
    assert recv(ws, "storage.open")["offset"] == "4097"
    send(ws, "storage.done", job=job, ok=True, result=meta)
    lab.poll(job, "done")


def test_access_and_cancel(lab):
    ws = lab.open_device()
    job, _, _ = begin(lab, ws, b"z")
    assert ws.recv(timeout=3)[4:] == b"z"
    assert lab.call("start", path="/x", source=str(lab.source))["error"] == "busy"
    assert lab.call("cancel")["error"] == "job_required"
    lab.env.update(PLATFORM="gadget", ACTOR_ID="two", CHAT_ID=lab.device)
    assert lab.call()["result"]["job"] == job
    lab.env.update(PROFILE="elsewhere")
    assert lab.call(job=job)["error"] == "not_found"
    lab.env.update(PROFILE="default")
    lab.actor.generation = "new"
    assert lab.call(job=job)["error"] == "not_found"
    lab.actor.generation = "first"
    lab.actor.revoked.add("two")
    assert lab.call(job=job)["error"] == "not_authorized"
    lab.actor.revoked.clear()
    other = secrets.token_bytes(32)
    lab.open_device(identity=other)
    assert lab.call(job=job, device_id=protocol.device_id_for_key(other))["error"] == "not_found"
    assert lab.call("cancel", job=job)["result"]["error"] == "cancelled"
    assert recv(ws, "storage.cancel")["job"] == job
    assert lab.call("cancel", job=job)["result"]["error"] == "cancelled"
    assert lab.call()["result"] == {}


def test_legacy_and_policy(lab):
    ws = lab.open_device(caps=None)
    assert len(lab.hub.get(lab.device).actions) == 14
    assert lab.call("start", path="/a", source="a")["error"] == "disabled"
    ws.close()
    lab.open_device()
    for source in ("a", "/elsewhere", "https://example.com/file", "/etc/passwd"):
        assert lab.call("start", path="/a", source=source)["error"] == "invalid_path"
    lab.env.update(KEY="")
    assert lab.call("start", path="/a", source=str(lab.source))["error"] == "invalid_path"


def test_limits_and_expiry(lab):
    lab.open_device()
    jobs = lab.hub.storage_jobs
    assert jobs.limit == 536870912
    jobs.limit = 5
    lab.source.write_bytes(b"123456")
    job = lab.call("start", path="/x", source=str(lab.source))["result"]["job"]
    assert lab.poll(job, "failed")["error"] == "too_large"
    jobs.jobs[job].updated -= storage.TTL
    assert lab.call(job=job)["error"] == "not_found"
    for size, limit in ((4, 5), (5, 5), (6, 0)):
        storage._check_size(size, limit, lab.tmp_path)


def test_action_job(lab):
    from concurrent.futures import ThreadPoolExecutor
    ws = lab.open_device()
    with ThreadPoolExecutor(1) as pool:
        call = pool.submit(tools.gadget_action, dict(action="storage.checksum", args={"path": "/x"}))
        action = recv(ws, "action")
        job = action["id"]
        send(ws, "action.result", id=job, ok=True, result=dict(accepted=True, job=job))
        send(ws, "storage.done", job=job, ok=True, result=dict(size="0", sha256=EMPTY))
        assert json.loads(call.result())["result"]["job"] == job
    assert lab.poll(job, "done")["result"] == dict(size="0", sha256=EMPTY)
    query = dict(action="storage.job", args=dict(job=job, operation="status"))
    assert json.loads(tools.gadget_action(query))["result"]["state"] == "done"


def test_expired_while_offline(lab):
    ws = lab.open_device()
    job, _, _ = begin(lab, ws, b"x")
    assert ws.recv(timeout=3)[4:] == b"x"
    ws.close()
    wait_until(lambda: not lab.hub.get(lab.device))
    jobs = lab.hub.storage_jobs
    assert jobs.jobs[job].state == "paused"
    jobs.jobs[job].updated -= storage.TTL
    ws = lab.open_device(dict(CAPS, pending=job))
    assert recv(ws, "storage.cancel")["job"] == job
    assert lab.call(job=job)["result"]["error"] == "expired"
    assert not jobs.part(jobs.jobs[job]).exists()
    ws.close()
    wait_until(lambda: not lab.hub.get(lab.device))
    jobs.jobs[job].updated -= storage.TTL
    ws = lab.open_device(dict(CAPS, pending=job))
    assert recv(ws, "storage.cancel")["job"] == job
    assert lab.call(job=job)["error"] == "not_found"


def test_download_bad_hash_never_published(lab):
    ws = lab.open_device()
    job, stream, meta = begin(lab, ws, b"safe", "download")
    assert recv(ws, "storage.ack")["offset"] == "0"
    ws.send(protocol.binary(5, stream, 0, b"oops"))
    assert recv(ws, "storage.cancel")["job"] == job
    assert lab.poll(job, "failed")["error"] == "checksum_mismatch"
    assert not list(lab.cache.iterdir())


def test_resume_checks_original_caller(lab):
    ws = lab.open_device()
    job, _, _ = begin(lab, ws, b"x")
    assert ws.recv(timeout=3)[4:] == b"x"
    ws.close()
    wait_until(lambda: not lab.hub.get(lab.device))
    lab.env.update(ACTOR_ID="two")
    lab.actor.revoked.add("one")
    ws = lab.open_device(dict(CAPS, pending=job))
    assert recv(ws, "storage.cancel")["job"] == job
    assert lab.poll(job, "failed")["error"] == "not_authorized"


def test_cancel_even_if_status_cannot_be_saved(lab, monkeypatch):
    import errno
    ws = lab.open_device()
    job, _, _ = begin(lab, ws, b"abort")
    assert ws.recv(timeout=3)[4:] == b"abort"
    jobs = lab.hub.storage_jobs

    def disk_full(_):
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(jobs, "save", disk_full)
    assert lab.call("cancel", job=job)["result"]["error"] == "cancelled"
    assert recv(ws, "storage.cancel")["job"] == job
    assert job not in jobs.live
    assert not jobs.part(jobs.jobs[job]).exists()


def test_profile_switch_needs_separate_device_grant(monkeypatch):
    approvals = []
    class Store:
        def __init__(self, profile):
            self.profile = profile

        def list_approved(self, platform):
            return approvals if self.profile == "second" else [dict(user_id="dev", approved_at=1)]
    monkeypatch.setitem(sys.modules, "gateway.pairing", SimpleNamespace(PairingStore=Store))
    adapter = SimpleNamespace(_owner_profile="default", _face_profile=lambda s: "second",
                              _verdict=lambda s: True, _is_sender_authorized=lambda *a, **kw: True,
                              _store=SimpleNamespace(devices=lambda: {"dev": dict(pending=False, enrolled_at=1)}))
    actor = dict(profile="second", platform="gadget", actor_id="dev", chat_type="dm", chat_id="dev", thread_id="")
    session = SimpleNamespace(device_id="dev")
    with pytest.raises(ValueError, match="not_authorized"):
        storage.authorize(adapter, session, actor)
    approvals.append(dict(user_id="dev", approved_at=3))
    first = storage.authorize(adapter, session, actor)
    approvals[0]["approved_at"] = 4
    assert storage.authorize(adapter, session, actor) != first
