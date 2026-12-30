"""Exercise the real Gadget tool routing with two in-memory device sessions."""

import json
import sys
from types import SimpleNamespace

import pytest

from hermes_gadget_plugin import tools
from hermes_gadget_plugin.hub import DeviceHub, DeviceSession


RESULTS = {
    "system.status": dict(uptime_s=7200, internal_free_bytes=90000,
                          internal_min_free_bytes=55000, internal_largest_bytes=41000),
    "power.status": dict(sample_age_ms=990, battery_mv=3830, battery_percent=None,
                         battery_present=None, charging=None, external_power=None),
    "wifi.status": dict(connected=True, rssi_dbm=-58),
}


@pytest.fixture
def status_pair(monkeypatch, loop_thread):
    # Explicit gadget targets work even outside a Hermes conversation.
    monkeypatch.setitem(sys.modules, "gateway.session_context", SimpleNamespace(get_session_env=lambda key: None))
    hub = DeviceHub(SimpleNamespace(devices=lambda: {}), None)
    adapter = SimpleNamespace(hub=hub, loop=loop_thread.loop)
    monkeypatch.setattr(tools, "_adapter", lambda: adapter)
    frames = []
    errors = []

    class Wire:
        remote_address = ("127.0.0.1", 1)

        def __init__(self, device):
            self.device = device

        async def send(self, raw):
            request = json.loads(raw)
            frames.append((self.device, request))
            reply = dict(type="action.result", id=request["id"], ok=not errors)
            if errors:
                reply["error"] = errors.pop()
            else:
                reply["result"] = RESULTS[request["name"]]
            await hub._h_action_result(hub.sessions[self.device], reply)

    schema = dict(type="object", properties={}, additionalProperties=False)
    actions = [dict(name=name, description=description, params=schema) for name, description in (
        ("system.status", "Read uptime in seconds and internal heap statistics in bytes."),
        ("power.status", "Read the latest power sample and its age in milliseconds. "
                         "Unknown values are null. Battery voltage is in mV."),
        ("wifi.status", "Read current Wi-Fi association and signal strength in dBm. "
                        "This does not check internet access."),
    )]
    for device in ("lab-v11", "other"):
        session = DeviceSession(hub, Wire(device), dict(device_id=device, actions=actions))
        session.paired = True
        hub.sessions[device] = session
    return hub, frames, errors


def test_status_discovery_and_calls(status_pair):
    hub, frames, errors = status_pair
    listed = json.loads(tools.gadget_devices({}))
    device = next(d for d in listed["connected"] if d["device_id"] == "lab-v11")
    assert set(RESULTS) == {a["name"] for a in device["actions"]}
    for name, expected in RESULTS.items():
        reply = json.loads(tools.gadget_action(dict(gadget="lab-v11", action=name)))
        target, sent = frames[-1]
        assert target == "lab-v11" and sent["args"] == {} and sent["name"] == name
        assert reply["success"] is True and reply["result"] == expected
        assert reply["device"] == device["name"]
        assert name in hub.sessions["lab-v11"].prompt_context()

    errors.append("power_stale")
    call = dict(gadget="lab-v11", action="power.status")
    assert json.loads(tools.gadget_action(call)) == {"success": False, "error": "power_stale"}
    assert json.loads(tools.gadget_action(call))["result"] == RESULTS["power.status"]
    assert len({frame["id"] for _, frame in frames}) == len(frames) == 5


def test_status_target_is_not_substituted(status_pair):
    hub, frames, _ = status_pair
    hub.sessions["lab-v11"].paired = False
    call = dict(gadget="lab-v11", action="wifi.status")
    denied = json.loads(tools.gadget_action(call))
    assert denied["success"] is False and "pairing" in denied["error"]
    del hub.sessions["lab-v11"]
    offline = json.loads(tools.gadget_action(call))
    assert offline["success"] is False and "no connected gadget" in offline["error"]
    assert frames == []


@pytest.fixture(scope="module")
def peripheral_hello():
    """Use the actual host firmware's schemas when checking the v1.1 release."""
    import os
    import subprocess
    from pathlib import Path

    if os.environ.get("HG_CHECK_V11") != "1":
        pytest.skip("requires a compiled host suite")
    binary = Path(__file__).resolve().parents[1] / "build/host/hg_core_tests"
    out = subprocess.check_output([binary], env=dict(os.environ, HG_MEASURE_HELLO="1"), text=True)
    frames = [json.loads(line[6:]) for line in out.splitlines() if line.startswith("HELLO ")]
    assert len(frames) == 1
    return frames[0]


def test_peripheral_hello_over_websocket(devserver, peripheral_hello):
    """Send the entire firmware hello over loopback, using a fresh test identity."""
    import base64
    import secrets

    from hermes_gadget_plugin import protocol
    from websockets.sync.client import connect

    hub, _brain, url = devserver()
    key = secrets.token_bytes(32)
    device = protocol.device_id_for_key(key)
    with connect(url, subprotocols=["hermes-gadget.v1"]) as ws:
        ws.send(json.dumps(dict(peripheral_hello, device_id=device), separators=(",", ":")))
        assert json.loads(ws.recv(timeout=5))["type"] == "challenge"
        ws.send(json.dumps(dict(type="auth", key=base64.b64encode(key).decode())))
        assert json.loads(ws.recv(timeout=5))["type"] == "welcome"
        assert hub.sessions[device].actions == peripheral_hello["actions"]


def test_peripherals_through_hub(status_pair, monkeypatch, peripheral_hello):
    actions = peripheral_hello["actions"]
    assert len({a["name"] for a in actions}) == len(actions) == 14
    hub, calls, errors = status_pair
    hub.sessions["lab-v11"].actions = actions
    cases = (
        ("led.set", dict(color="green", times=2), dict(led="green", on=False, brightness=25, times=2)),
        ("buzzer.beep", dict(times=2), dict(beeped=2)),
        ("audio.level", {}, dict(rms_dbfs=-50, peak_dbfs=-34, duration_ms=250)),
        ("ir.send", dict(protocol="NEC", address=0, command=69), dict(protocol="NEC", frames_sent=1)),
    )
    listed = json.loads(tools.gadget_devices({}))
    device = next(d for d in listed["connected"] if d["device_id"] == "lab-v11")
    schemas = {a["name"]: a["params"] for a in device["actions"]}
    for name, args, expected in cases:
        assert set(args) <= schemas[name]["properties"].keys()
        assert schemas[name]["additionalProperties"] is False
        monkeypatch.setitem(RESULTS, name, expected)
        call = dict(gadget="lab-v11", action=name, args=args)
        assert json.loads(tools.gadget_action(call))["result"] == expected
        assert calls[-1][0] == "lab-v11" and calls[-1][1]["args"] == args
        errors.append("interrupted")
        assert json.loads(tools.gadget_action(call)) == {"success": False, "error": "interrupted"}
