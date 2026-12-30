"""Configure one saved Wi-Fi network locally over USB. Requires pyserial."""
import argparse
import getpass
import json
import time
import warnings


def wait_for(port, marker, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        line = port.readline().strip()
        if line == marker:
            return
        if line.startswith(b"@error"):
            raise SystemExit("Device rejected setup. Check Wi-Fi, WSS and proxy settings.")
    raise SystemExit("No confirmation from device. Check firmware and USB before retrying.")


def configure(port, ssid, proxy):
    payload = json.dumps({"ssid": ssid, "proxy": proxy}, ensure_ascii=False,
                         separators=(",", ":")).encode()
    if len(payload) > 2048:
        raise SystemExit("Proxy profile too long.")
    port.reset_input_buffer()
    port.write(b"proxy\r")
    wait_for(port, b"@proxy ready")
    # The device acknowledges each full block outside the echoing REPL.
    while len(payload) >= 96:
        port.write(payload[:96])
        wait_for(port, b"@proxy more")
        payload = payload[96:]
    port.write(payload + b"\r")
    wait_for(port, b"@ok proxy")


def main():
    import serial
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="Local USB serial port")
    args = parser.parse_args()
    ssid = input("Saved Wi-Fi name: ")
    mode = input("Proxy (off/http/socks5): ").strip()
    if mode not in ("off", "http", "socks5"):
        parser.error("Unknown proxy type")
    proxy = {"type": mode}
    if mode != "off":
        proxy["host"] = input("Proxy hostname or IPv4 (blank for gateway): ").strip()
        value = input("Proxy port: ").strip()
        if not value.isdecimal() or not 1 <= int(value) <= 65535:
            parser.error("Invalid port")
        proxy["port"] = int(value)
        proxy["direct"] = input("Try direct if unreachable? [y/N] ").lower() == "y"
        if input("Use authentication? [y/N] ").lower() == "y":
            print("Only use trusted networks. Proxy credentials travel before TLS.")
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                proxy["user"] = getpass.getpass("Proxy username: ")
                proxy["pass"] = getpass.getpass("Proxy password: ")
    with serial.Serial(args.device, 115200, timeout=0.25, write_timeout=3) as port:
        configure(port, ssid, proxy)
    print("Proxy settings saved.")


if __name__ == "__main__":
    main()
