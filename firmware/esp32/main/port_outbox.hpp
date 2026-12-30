#pragma once
namespace hg { struct OutboxStore; }

namespace hgp {
struct OutboxPins { int cs, mosi, clk, miso; };
OutboxPins cardputer_outbox_pins();
hg::OutboxStore* cardputer_outbox();
}  // namespace hgp
