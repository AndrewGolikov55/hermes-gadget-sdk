"""Opt-in check against the actual app slot, independent of PlatformIO's default partitions."""
import os
import re
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parents[1] / "firmware/esp32/.pio/build/cardputer-v11"


@pytest.mark.skipif(os.environ.get("HG_CHECK_V11") != "1", reason="needs linked Cardputer v1.1 image")
def test_v11_linked_budget():
    binary = BUILD / "firmware.bin"
    link_map = (BUILD / "hermes_gadget.map").read_text(encoding="utf-8")
    # The same names also appear in discarded sections and the cross-reference table.
    live = link_map.split("Linker script and memory map", 1)[1].split("Cross Reference Table", 1)[0]
    symbols = set(re.findall(r"^\s+0x[0-9a-f]+\s+(\w+)\s*$", live, flags=re.M))
    for symbol in ("esp_vfs_fat_sdspi_mount", "mbedtls_gcm_auth_decrypt",
                   "mbedtls_gcm_crypt_and_tag", "nvs_set_blob", "fsync", "opendir"):
        assert symbol in symbols, f"Missing live symbol: {symbol}"
    assert 0 < binary.stat().st_size <= 1_769_472


def test_v11_detects_lost_microphone_dma():
    # A host mic cannot emulate a dropped DMA block before events::post.
    audio = (BUILD.parents[2] / "main/port_audio.cpp").read_text()
    assert "on_recv_q_ovf" in audio
    assert "i2s_channel_register_event_callback(rx_" in audio
    assert "rc != ESP_OK && rc != ESP_ERR_TIMEOUT" in audio
