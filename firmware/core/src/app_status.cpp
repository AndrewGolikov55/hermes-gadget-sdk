#include "hg/app.hpp"

#include <utility>

namespace hg {
namespace {
Action status_action(const char* name, const char* description) {
  Action a;
  a.name = name;
  a.description = description;
  a.params.set("type", "object").set("properties", json::Value::object()).set("additionalProperties", false);
  return a;
}

bool valid_status_args(const json::Value& args, std::string& error) {
  if (args.is_object() && args.size() == 0) return true;
  error = "invalid_args";
  return false;
}
}  // namespace

void App::add_system_status_action(SystemStatus (*read)()) {
  if (!read) return;
  auto a = status_action("system.status", "Read uptime in seconds and internal heap statistics in bytes.");
  a.handler = [read](const json::Value& args, json::Value& result, std::string& error) {
    if (!valid_status_args(args, error)) return false;
    const auto s = read();
    result.set("uptime_s", static_cast<unsigned long long>(s.uptime_s))
        .set("internal_free_bytes", s.internal_free_bytes)
        .set("internal_min_free_bytes", s.internal_min_free_bytes)
        .set("internal_largest_bytes", s.internal_largest_bytes);
    return true;
  };
  add_action(std::move(a));
}

void App::add_voltage_status_action() {
  if (!hal_.power) return;
  auto a = status_action("power.status",
                         "Read the latest power sample and its age in milliseconds. Unknown values are null. "
                         "Battery voltage is in mV.");
  a.handler = [this](const json::Value& args, json::Value& result, std::string& error) {
    if (!valid_status_args(args, error)) return false;
    // Use the last attempt, even when it failed. Never poll the ADC from an action.
    if (!power_status_ || !power_status_->battery_mv) {
      error = "power_unavailable";
      return false;
    }
    const uint32_t age = now() - power_read_at_;
    if (age > 6000) {  // 5 s poll interval plus 1 s of scheduling slack
      error = "power_stale";
      return false;
    }
    // This board only measures voltage. Screen estimates are not gauge readings.
    result.set("sample_age_ms", age).set("battery_mv", *power_status_->battery_mv);
    for (auto key : {"battery_percent", "battery_present", "charging", "external_power"})
      result.set(key, json::Value{});
    return true;
  };
  add_action(std::move(a));
}

void App::add_wifi_status_action(bool (*read)(std::optional<int>&)) {
  if (!read) return;
  auto a = status_action("wifi.status", "Read current Wi-Fi association and signal strength in dBm. "
                                        "This does not check internet access.");
  a.handler = [read](const json::Value& args, json::Value& result, std::string& error) {
    if (!valid_status_args(args, error)) return false;
    std::optional<int> rssi;
    if (!read(rssi)) {
      error = "wifi_unavailable";
      return false;
    }
    result.set("connected", rssi.has_value()).set("rssi_dbm", rssi ? json::Value(*rssi) : json::Value{});
    return true;
  };
  add_action(std::move(a));
}

}  // namespace hg
