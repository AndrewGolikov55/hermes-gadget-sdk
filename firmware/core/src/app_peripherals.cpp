#include "hg/app.hpp"
#include "hg/protocol.hpp"

#if HG_PERIPHERALS
namespace hg {

bool App::defer_action(PeripheralJob& job, std::string& error) {
  if (job_) {
    error = "busy";
    return false;
  }
  job_ = &job;
  job_start_ = now();
  return true;
}

void App::finish_peripheral(const char* error, json::Value result) {
  job_ = nullptr;
  if (error) {
    auto reply = proto::message("action.result");
    reply.set("id", job_id_).set("ok", !*error);
    if (*error) reply.set("error", error);
    else reply.set("result", std::move(result));
    send(reply);
  }
  job_id_ = {};
}

void App::stop_peripheral(const char* reason) {
  if (!job_) return;
  job_->cancel();
  finish_peripheral(reason, {});
}

void App::peripheral_tick() {
  const uint32_t t = now();
  if (peripheral_ && peripheral_->pending_clear && peripheral_->full_light &&
      t - peripheral_->last_clear >= 250) {
    peripheral_->last_clear = t;
    peripheral_->darken();
  }
  if (!job_) return;
  if (t - job_start_ >= 2000) return stop_peripheral("timeout");
  json::Value result = json::Value::object();
  if (const char* status = job_->poll(t, result)) {
    if (*status) job_->cancel();
    finish_peripheral(status, std::move(result));
  }
}

namespace {
using json::Value;
using P = Peripherals;

bool fail(std::string& error, const char* reason = "invalid_args") {
  error = reason;
  return false;
}

bool integer(const Value& v, int lo, int hi) {
  return v.is_number() && v.as_number() >= lo && v.as_number() <= hi && v.as_number() == v.as_int();
}

#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_RGB
int rgb(std::string& text) {
  for (char& c : text)
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
  const char* names[] = {"off", "red", "green", "blue", "white", "yellow", "cyan", "magenta"};
  constexpr int colors[] = {0, 0xff0000, 0x00ff00, 0x0000ff, 0xffffff, 0xffff00, 0x00ffff, 0xff00ff};
  for (int i = 0; i < 8; ++i)
    if (text == names[i]) return colors[i];
  if (text.size() != 7 || text[0] != '#') return -1;
  int c = 0;
  for (size_t i = 1; i < 7; ++i) {
    char x = text[i];
    if (x >= '0' && x <= '9') c = c * 16 + x - '0';
    else if (x >= 'a' && x <= 'f') c = c * 16 + x - 'a' + 10;
    else return -1;
  }
  return c;
}
#endif

}  // namespace

bool App::audio_available(std::string& error) const {
  if (peripheral_->audio() || mode_ == Mode::Listening || recording_unsent() || speaking() ||
      alarm_ || hardware_check_ != HardwareCheck::None)
    return fail(error, "audio_busy");
  if (job_) return fail(error, "busy");
  return true;
}

void App::interrupt_audio() {
  if (peripheral_ && peripheral_->audio()) stop_peripheral("interrupted");
}

void App::add_peripherals(Peripherals& p) {
  peripheral_ = &p;
  auto expose = [this](const char* name, const char* description, const char* schema, auto handler) {
    Action a;
    a.name = name;
    a.description = description;
    if (!json::parse(schema, a.params)) return;
    a.handler = [this, handler](const Value& args, Value& out, std::string& error) {
      if (!online() || !paired_) return fail(error, "not_paired");
      return handler(args, out, error);
    };
    add_action(std::move(a));
  };
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_RGB
  if ((p.available & P::Led) && hal_.display && hal_.display->info().has_backlight) {
    expose("led.set", "LED: red, green, blue, white, yellow, cyan, magenta, #rrggbb or off. "
           "Needs 100% backlight. Do not raise it automatically. Omit times for steady light.",
           R"({"type":"object","properties":{"color":{"type":"string"},"brightness":{"type":"integer","minimum":1,"maximum":100},"times":{"type":"integer","minimum":1,"maximum":5}},"required":["color"],"additionalProperties":false})",
           [this, &p](const Value& args, Value& out, std::string& error) {
      std::string text = args["color"].as_string();
      const int code = rgb(text);
      if (code < 0 || !args.is_object()) return fail(error);
      unsigned times = 0, brightness = 25;
      for (const auto& kv : args.members()) {
        if (kv.first == "color") continue;
        if (!code) return fail(error);
        if (kv.first == "times" && integer(kv.second, 1, 5)) times = kv.second.as_int();
        else if (kv.first == "brightness" && integer(kv.second, 1, 100)) brightness = kv.second.as_int();
        else return fail(error);
      }
      if (!code) {
        if (p.active == P::Led) stop_peripheral("interrupted");
        if (p.full_light && !p.set_led(0)) return fail(error, "hardware_error");
        if (!p.full_light) p.pending_clear = true;
        out.set("led", "off").set("on", false);
        return true;
      }
      if (job_) return fail(error, "busy");
      if (!p.full_light) return fail(error, "backlight_required");
      p.color = 0;
      for (int i = 0; i < 24; i += 8) {
        const unsigned channel = (code >> i) & 255;
        const unsigned scaled = (channel * brightness + 50) / 100;
        // Keep each nonzero channel visible at minimum brightness.
        if (channel) p.color |= (scaled ? scaled : 1u) << i;
      }
      if (!p.set_led(p.color)) return fail(error, "hardware_error");
      out.set("led", text).set("brightness", brightness).set("on", !times);
      if (!times) return true;
      out.set("times", times);
      p.response = std::move(out);
      p.active = P::Led;
      p.count = times;
      p.phase = 0;
      p.since = now();
      return defer_action(p, error);
    });
  }
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_BEEP
  if ((p.available & P::Beep) && hal_.speaker) {
    expose("buzzer.beep", "Play short beeps at the current volume. Voice takes priority.",
           R"({"type":"object","properties":{"times":{"type":"integer","minimum":1,"maximum":5},"frequency_hz":{"type":"integer","minimum":300,"maximum":3000},"duration_ms":{"type":"integer","minimum":40,"maximum":200}},"additionalProperties":false})",
           [this, &p](const Value& args, Value&, std::string& error) {
      if (!args.is_object()) return fail(error);
      unsigned times = 1, hz = 880, ms = 100;
      for (const auto& kv : args.members()) {
        if (kv.first == "times" && integer(kv.second, 1, 5)) times = kv.second.as_int();
        else if (kv.first == "frequency_hz" && integer(kv.second, 300, 3000)) hz = kv.second.as_int();
        else if (kv.first == "duration_ms" && integer(kv.second, 40, 200)) ms = kv.second.as_int();
        else return fail(error);
      }
      if (!audio_available(error)) return false;
      if (face_down_ || !volume_) return fail(error, "muted");
      if (!p.beep(hz, ms)) return fail(error, "hardware_error");
      p.active = P::Beep;
      p.since = now();
      p.frequency = hz;
      p.duration = ms;
      p.phase = 0;
      p.count = times;
      return defer_action(p, error);
    });
  }
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_LEVEL
  if ((p.available & P::Level) && hal_.mic) {
    expose("audio.level", "Measure relative sound for 250 ms. Returns digital RMS and peak in dBFS, not SPL or dBA. No recording.",
           R"({"type":"object","properties":{},"additionalProperties":false})",
           [this, &p](const Value& args, Value&, std::string& error) {
      if (!args.is_object() || args.size()) return fail(error);
      if (!audio_available(error)) return false;
      const auto t = now();
      if (p.measured && t - p.last_measure < 1000) return fail(error, "rate_limited");
      if (!p.measure()) return fail(error, "hardware_error");
      p.last_measure = t;
      p.measured = true;
      p.active = P::Level;
      return defer_action(p, error);
    });
  }
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_IR
  if (p.available & P::Ir) {
    expose("ir.send", "Send a known standard NEC code to your appliance. Never guess codes. "
           "Repeats are extra short frames. Transmission does not confirm reception.",
           R"({"type":"object","properties":{"protocol":{"type":"string","enum":["NEC"]},"address":{"type":"integer","minimum":0,"maximum":255},"command":{"type":"integer","minimum":0,"maximum":255},"repeats":{"type":"integer","minimum":0,"maximum":2}},"required":["protocol","address","command"],"additionalProperties":false})",
           [this, &p](const Value& args, Value&, std::string& error) {
      if (!args.is_object() || !args["protocol"].is_string() ||
          !integer(args["address"], 0, 255) || !integer(args["command"], 0, 255) ||
          args.size() != (args.has("repeats") ? 4u : 3u) ||
          (args.has("repeats") && !integer(args["repeats"], 0, 2))) return fail(error);
      if (args["protocol"].as_string() != "NEC") return fail(error, "unsupported_protocol");
      if (job_) return fail(error, "busy");
      const uint32_t t = now();
      if (p.transmitted && t - p.last_ir < 500) return fail(error, "rate_limited");
      if (!p.infrared(args["address"].as_int(), args["command"].as_int(), false))
        return fail(error, "hardware_error");
      p.count = 1 + args["repeats"].as_int();
      p.phase = 1;
      p.last_ir = p.since = t;
      p.transmitted = true;
      p.active = P::Ir;
      return defer_action(p, error);
    });
  }
#endif
}

bool Peripherals::set_led(uint32_t value) {
  // A failed transfer leaves the physical output unknown. Keep trying
  // to clear it even after the operation or its session has ended.
  pending_clear = !led(value);
  if (!pending_clear) lit = value != 0;
  return !pending_clear;
}

void Peripherals::darken() {
  if (full_light && (lit || pending_clear)) set_led(0);
}

void Peripherals::stop() {
  if (active == Led) darken();
  if (active == Beep) silence();
  if (active == Ir) stop_ir();
  if (active == Level) end_measure();
  active = None;
  response = {};
}

const char* Peripherals::step(uint32_t now, Value& result) {
  switch (active) {
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_RGB
    case Led:
      if (now - since < 150) return nullptr;
      since = now;
      if (++phase < count * 2) {
        if (!set_led((phase & 1) ? 0 : color)) return "hardware_error";
        return nullptr;
      }
      break;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_BEEP
    case Beep: {
      const char* done = sound_done();
      if (!done || *done) return done;
      if (phase + 1 < count) {
        // Count padding and DMA drain toward the pause between notes.
        if (now - since < duration + 100) return nullptr;
        if (!beep(frequency, duration)) return "hardware_error";
        since = now;
        ++phase;
        return nullptr;
      }
      response.set("beeped", count);
      break;
    }
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_LEVEL
    case Level: {
      int rms = 0, peak = 0;
      const char* done = level_done(rms, peak);
      if (!done || *done) return done;
      end_measure();
      response.set("rms_dbfs", rms).set("peak_dbfs", peak).set("duration_ms", 250);
      break;
    }
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_ACTION_IR
    case Ir: {
      const char* done = ir_done();
      if (!done || *done) return done;
      if (phase < count) {
        if (now - since < 110) return nullptr;
        if (!infrared(0, 0, true)) return "hardware_error";
        ++phase;
        since = now;
        return nullptr;
      }
      response.set("protocol", "NEC").set("frames_sent", phase);
      break;
    }
#endif
    default: return "hardware_error";
  }
  active = None;
  result = std::move(response);
  return "";
}
}  // namespace hg
#endif
