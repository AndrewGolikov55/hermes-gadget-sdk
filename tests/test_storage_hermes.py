"""Exercise the real Hermes session context and attachment policy when installed."""
from concurrent.futures import ThreadPoolExecutor
import base64
import json
import secrets

import pytest
from websockets.sync.client import connect

from conftest import requires_hermes
from hermes_gadget_plugin import protocol, storage, tools


@requires_hermes
def test_hermes_policy_and_desk(gadget, tmp_path, monkeypatch):
    from gateway.session_context import set_session_vars, clear_session_vars
    from gateway.platforms import base

    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    key = secrets.token_bytes(32)
    device = protocol.device_id_for_key(key)
    gadget.authorized.add(device)
    caps = dict(storage=dict(v=1, block=4096, actions=list(storage.ACTIONS), upload=True, download=True))
    with connect(gadget.url, subprotocols=[protocol.SUBPROTOCOL]) as ws:
        ws.send(json.dumps(dict(type="hello", proto=1, device_id=device, caps=caps)))
        assert json.loads(ws.recv(timeout=3))["type"] == "challenge"
        ws.send(json.dumps(dict(type="auth", key=base64.b64encode(key).decode())))
        assert json.loads(ws.recv(timeout=3))["storage"]["v"] == 1
        with ThreadPoolExecutor(1) as pool:
            args = dict(kind="action", action="storage.list", device=device, args={"path": "/"})
            response = pool.submit(gadget.run, gadget.adapter._desk_request(args))
            while True:
                msg = json.loads(ws.recv(timeout=3))
                if msg["type"] == "action":
                    break
            assert msg["name"] == "storage.list" and msg["args"] == {"path": "/"}
            ws.send(json.dumps(dict(type="action.result", id=msg["id"], ok=True, result={"entries": []})))
            assert response.result(timeout=4) == {"ok": True, "result": {"entries": []}}
        tokens = set_session_vars(platform="gadget", chat_id=device, user_id=device, chat_type="dm",
                                  session_key="test-session", profile="default")
        try:
            attachment = base.get_document_cache_dir() / "synthetic.txt"
            attachment.write_bytes(b"attachment")
            assert storage._attachment(str(attachment)) == attachment.resolve()
            assert storage._cache("/sample.jpg").parent == base.get_image_cache_dir().resolve()
            with pytest.raises(ValueError):
                storage._attachment(str(tmp_path / ".env"))
            assert json.loads(tools.gadget_download({"operation": "status"}))["result"] == {}
            gadget.authorized.clear()
            assert json.loads(tools.gadget_download({"operation": "status"}))["success"] is False
        finally:
            clear_session_vars(tokens)
