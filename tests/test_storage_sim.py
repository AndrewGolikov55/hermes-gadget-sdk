"""The actual C++ simulator and Python file tools on a local WebSocket."""
import hashlib
import json
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from conftest import requires_sim
from test_storage import lab
from hermes_gadget_plugin import tools

pytestmark = [requires_sim, pytest.mark.skipif(sys.platform == "win32", reason="POSIX test volume")]


@pytest.mark.parametrize("size", [0, 4097])
def test_card_round_trip(make_sim, lab, size):
    state = lab.tmp_path / "device"
    state.mkdir()
    (state / "nvs.json").write_text('{"file_mode":"3"}')
    sim = make_sim(lab.url)
    assert sim.wait_for(lambda: sim.last_received("welcome"), timeout=5)
    assert sim.last_received("welcome").get("storage", {}).get("v") == 1
    data = bytes(i % 256 for i in range(size))
    lab.source.write_bytes(data)
    path = "/Отчёт 1.bin"
    for direction in ("upload", "download"):
        opt = dict(source=str(lab.source)) if direction == "upload" else {}
        response = lab.call("start", direction, path=path, **opt)
        assert response["success"], response
        job = response["result"]["job"]
        def completed():
            status = lab.call(job=job, direction=direction)["result"]
            assert status["state"] not in ("failed", "cancelled", "error"), status
            return status["state"] == "done"
        assert sim.wait_for(completed, timeout=8), lab.call(job=job, direction=direction)
        assert lab.poll(job, "done", direction)["result"]["sha256"] == hashlib.sha256(data).hexdigest()
    cached, = lab.cache.iterdir()
    assert cached.read_bytes() == data
    with ThreadPoolExecutor(1) as pool:
        def action(name, **args):
            call = pool.submit(tools.gadget_action, dict(action="storage." + name, args=args))
            assert sim.wait_for(call.done, timeout=5)
            return json.loads(call.result())["result"]
        assert action("stat", path=path)["size"] == str(size)
        assert action("list", path="/")["entries"][0]["name"] == path[1:]
        action("delete", path=path)
        assert action("list", path="/")["entries"] == []


def test_resume_after_dropped_second_block(make_sim, lab, monkeypatch):
    state = lab.tmp_path / "device"
    state.mkdir()
    (state / "nvs.json").write_text('{"file_mode":"3"}')
    sim = make_sim(lab.url)
    assert sim.wait_for(lambda: sim.last_received("welcome"), timeout=5)
    data = b"head" * 1024 + b"tail"
    lab.source.write_bytes(data)
    deliver = sim.device.transport_binary
    dropped = []

    def intercept(packet):
        if packet[0] == 5 and packet[2] == 1 and not dropped:
            dropped.append(True)
            return
        deliver(packet)

    monkeypatch.setattr(sim.device, "transport_binary", intercept)
    response = lab.call("start", "upload", path="/resume", source=str(lab.source))
    job = response["result"]["job"]
    assert sim.wait_for(lambda: dropped, timeout=5)
    sim.set_network(False)
    sim.run_for(.3)
    sim.set_network(True)
    assert sim.wait_for(lambda: any(m.get("type") == "storage.done" for m in sim.sent), timeout=10)
    assert sim.last_received("storage.open")["offset"] == "4096"
    assert lab.poll(job, "done")["result"]["sha256"] == hashlib.sha256(data).hexdigest()
