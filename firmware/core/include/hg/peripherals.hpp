#pragma once

#include "hg/json.hpp"

// Selected by the board, tested against fake drivers on the host.
#if !defined(ESP_PLATFORM) || defined(CONFIG_HG_BOARD_CARDPUTER_V11)
#define HG_PERIPHERALS 1
namespace hg {

// Borrowed by App until the first terminal poll or cancel. All methods run
// on the app task. No background task may send a protocol response.
struct PeripheralJob {
  // nullptr: still running. Empty string: result ready. Otherwise an error code.
  virtual const char* poll(uint32_t now, json::Value& result) = 0;
  virtual void cancel() = 0;
};

// Standard NEC timings in microseconds. Keep each bit period exact when
// rounding the 562.5 us mark to a whole tick on a 1 MHz transmitter.
template <class Pulse>
void nec_frame(uint8_t address, uint8_t command, bool repeat, Pulse pulse) {
  pulse(9000, repeat ? 2250 : 4500);
  if (!repeat) {
    const uint8_t bytes[] = {address, uint8_t(~address), command, uint8_t(~command)};
    for (uint8_t b : bytes)
      for (unsigned i = 0; i < 8; ++i) pulse(563, (b & (1u << i)) ? 1687 : 562);
  }
  pulse(563, 1);
}

struct Peripherals : PeripheralJob {
  enum Kind : unsigned { None = 0, Led = 1, Beep = 2, Level = 4, Ir = 8 };
  unsigned available = 0;
  Kind active = None;
  bool full_light = false;
  bool lit = false;
  bool pending_clear = false;
  uint32_t last_clear = 0;
  bool set_led(uint32_t value);
  virtual bool led(uint32_t) { return false; }

  bool audio() const { return active == Beep || active == Level; }
  virtual bool beep(unsigned, unsigned) { return false; }
  virtual const char* sound_done() { return "hardware_error"; }
  virtual void silence() {}
  virtual bool measure() { return false; }
  virtual const char* level_done(int&, int&) { return "hardware_error"; }
  virtual void end_measure() {}
  uint32_t last_measure = 0;
  bool measured = false;
  virtual bool infrared(uint8_t, uint8_t, bool) { return false; }
  virtual const char* ir_done() { return "hardware_error"; }
  virtual void stop_ir() {}
  bool transmitted = false;
  uint32_t last_ir = 0;
  unsigned frequency = 0;
  unsigned duration = 0;

  uint32_t since = 0;
  unsigned count = 0;
  unsigned phase = 0;
  uint32_t color = 0;
  json::Value response;

  void darken();
  const char* poll(uint32_t now, json::Value& result) override { return step(now, result); }
  const char* step(uint32_t now, json::Value& result);
  void cancel() override { stop(); }
  void stop();
};

}  // namespace hg
#else
#define HG_PERIPHERALS 0
#endif
