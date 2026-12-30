// Cardputer K132-V11. Pin references: docs/hardware.md.
#include "port.hpp"
#include "port_peripherals.hpp"

#include "driver/ledc.h"
#include "driver/rmt_tx.h"

namespace hgp {
namespace {
#if CONFIG_HG_ACTION_RGB || CONFIG_HG_ACTION_IR
// Each transmitter owns its channel, encoder and buffer for the entire transfer.
struct Transmitter {
  rmt_channel_handle_t channel = nullptr;
  rmt_encoder_handle_t encoder = nullptr;

  bool init(gpio_num_t gpio, uint32_t hz, const rmt_carrier_config_t* carrier = nullptr) {
    rmt_tx_channel_config_t cfg{};
    cfg.clk_src = RMT_CLK_SRC_DEFAULT;
    cfg.gpio_num = gpio;
    cfg.resolution_hz = hz;
    cfg.mem_block_symbols = 48;
    cfg.trans_queue_depth = 1;
    rmt_copy_encoder_config_t copy{};
    if (rmt_new_tx_channel(&cfg, &channel) != ESP_OK) return false;
    if ((!carrier || rmt_apply_carrier(channel, carrier) == ESP_OK) &&
        rmt_new_copy_encoder(&copy, &encoder) == ESP_OK && rmt_enable(channel) == ESP_OK) return true;
    if (encoder) rmt_del_encoder(encoder);
    rmt_del_channel(channel);
    return false;
  }

  bool send(const rmt_symbol_word_t* symbols, size_t n) {
    rmt_transmit_config_t tx{};
    tx.flags.queue_nonblocking = 1;
    return rmt_transmit(channel, encoder, symbols, n * sizeof(*symbols), &tx) == ESP_OK;
  }
};
#endif

struct CardPeripherals final : hg::Peripherals {
#if CONFIG_HG_ACTION_IR
  Transmitter ir;
  rmt_symbol_word_t frame[34]{};
  std::atomic<bool> finished{false};

  bool begin_ir() {
    rmt_carrier_config_t carrier{};
    carrier.frequency_hz = 38000;
    carrier.duty_cycle = 0.33f;
    if (!ir.init(GPIO_NUM_44, 1000000, &carrier)) return false;
    rmt_tx_event_callbacks_t callbacks{};
    callbacks.on_trans_done = [](rmt_channel_handle_t, const rmt_tx_done_event_data_t*, void* ctx) {
      static_cast<CardPeripherals*>(ctx)->finished = true;
      return false;
    };
    return rmt_tx_register_event_callbacks(ir.channel, &callbacks, this) == ESP_OK;
  }

  bool infrared(uint8_t address, uint8_t command, bool repeat) override {
    if (rmt_tx_wait_all_done(ir.channel, 0) != ESP_OK) return false;
    size_t n = 0;
    hg::nec_frame(address, command, repeat, [&](unsigned mark, unsigned space) {
      auto& pulse = frame[n++];
      pulse.level0 = 1;
      pulse.duration0 = mark;
      pulse.level1 = 0;
      pulse.duration1 = space;
    });
    finished = false;
    return ir.send(frame, n);
  }

  const char* ir_done() override {
    if (!finished) return nullptr;
    return rmt_tx_wait_all_done(ir.channel, 0) == ESP_OK ? "" : "hardware_error";
  }

  void stop_ir() override {
    if (!finished && rmt_disable(ir.channel) == ESP_OK) rmt_enable(ir.channel);
  }
#endif
#if CONFIG_HG_ACTION_LEVEL
  I2sMic* mic = nullptr;
  bool measure() override { return mic->measure(); }
  const char* level_done(int& rms, int& peak) override { return mic->level_done(rms, peak); }
  void end_measure() override { mic->stop(); }
#endif
#if CONFIG_HG_ACTION_BEEP
  I2sSpeaker* speaker = nullptr;
  bool beep(unsigned hz, unsigned ms) override { return speaker->write_signal(hz, ms); }
  const char* sound_done() override {
    if (speaker->busy()) return nullptr;
    return speaker->write_failed() ? "hardware_error" : "";
  }
  void silence() override { if (speaker->busy()) speaker->abort(); }
#endif
#if CONFIG_HG_ACTION_RGB
  Transmitter rgb;
  rmt_symbol_word_t bits[24]{};

  bool led(uint32_t color) override {
    if (ledc_get_duty(LEDC_LOW_SPEED_MODE, LEDC_CHANNEL_0) != 1024) return false;
    if (rmt_tx_wait_all_done(rgb.channel, 0) != ESP_OK) return false;
    // WS2812B, GRB, MSB first. At 20 MHz each 25-tick bit takes 1.25 us.
    uint32_t grb = ((color & 0xff00) << 8) | ((color >> 8) & 0xff00) | (color & 255);
    for (auto& bit : bits) {
      bit.level0 = 1;
      bit.duration0 = (grb & 0x800000) ? 16 : 8;
      bit.level1 = 0;
      bit.duration1 = 25 - bit.duration0;
      grb <<= 1;
    }
    bits[23].duration1 += 6000;  // latch low for 300 us
    return rgb.send(bits, 24) && rmt_tx_wait_all_done(rgb.channel, 20) == ESP_OK;
  }
#endif
};
}  // namespace

void register_peripherals(hg::App& app, hg::Hal& hal) {
  static CardPeripherals p;
#if CONFIG_HG_ACTION_RGB
  if (hal.display && p.rgb.init(GPIO_NUM_21, 20000000) && p.led(0)) p.available |= p.Led;
#endif
#if CONFIG_HG_ACTION_BEEP
  if (hal.speaker) {
    p.speaker = static_cast<I2sSpeaker*>(hal.speaker);
    p.available |= p.Beep;
  }
#endif
#if CONFIG_HG_ACTION_LEVEL
  if (hal.mic) {
    p.mic = static_cast<I2sMic*>(hal.mic);
    p.available |= p.Level;
  }
#endif
#if CONFIG_HG_ACTION_IR
  if (p.begin_ir()) p.available |= p.Ir;
#endif
  if (p.available) app.add_peripherals(p);
}
}  // namespace hgp
