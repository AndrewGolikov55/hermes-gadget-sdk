#pragma once

#include <cstdint>
#include <string_view>
#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_BOARD_CARDPUTER_V11
#define HG_WIFI_PROXY 1
#else
#define HG_WIFI_PROXY 0
#endif

namespace hg {
namespace json { class Value; }

// Trivially copyable: setup requests cross the ESP event queue by value.
struct WifiProxy {
  enum Type : uint8_t { Off, Http, Socks, Invalid } type = Off;
  bool direct = false;
  uint16_t port = 0;
  char host[97] = {};  // empty selects the station gateway
  char user[41] = {};
  char pass[65] = {};
  char pin[16] = {};   // authenticated gateway, pinned on explicit setup
  bool needs_pin() const { return !host[0] && user[0]; }
  bool matches(std::string_view gateway) const {
    return !needs_pin() || (pin[0] && gateway == pin);
  }
};

bool proxy_host(std::string_view name);
bool parse_proxy(const json::Value& value, WifiProxy& out, bool stored = false);
json::Value proxy_json(const WifiProxy& proxy);
}  // namespace hg
