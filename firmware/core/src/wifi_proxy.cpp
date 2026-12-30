#include "hg/wifi_proxy.hpp"
#include "hg/json.hpp"
#include <cstring>

namespace hg {
bool proxy_host(std::string_view s) {
  if (s.empty() || s.size() > 253 || s.back() == '-' || s.back() == '.') return false;
  if (s.find_first_not_of("0123456789.") == std::string_view::npos) {
    unsigned value = 0, digits = 0, dots = 0;
    for (char c : s) {
      if (c == '.') {
        if (!digits || ++dots > 3) return false;
        digits = value = 0;
      } else {
        if (digits && !value) return false;  // ambiguous octal form
        value = value * 10 + c - '0';
        if (++digits > 3 || value > 255) return false;
      }
    }
    return dots == 3 && digits;
  }
  unsigned label = 0;
  char last = 0;
  for (char c : s) {
    if (c == '.') {
      if (!label || last == '-') return false;
      label = 0;
    } else {
      if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
          !(c >= '0' && c <= '9') && !(label && c == '-')) return false;
      if (++label > 63) return false;
    }
    last = c;
  }
  return true;
}

static bool field(const json::Value& v, char* dest, size_t size) {
  const auto& s = v.as_string();
  if (!v.is_string() || s.empty() || s.size() >= size) return false;
  for (unsigned char c : s) if (c < 32 || c == 127) return false;
  std::memcpy(dest, s.data(), s.size());
  return true;
}

bool parse_proxy(const json::Value& v, WifiProxy& p, bool stored) {
  p = {};
  const auto& type = v["type"].as_string();
  if (type == "off") return v.size() == 1;
  if (type == "http") p.type = WifiProxy::Http;
  else if (type == "socks5") p.type = WifiProxy::Socks;
  else return false;
  // A misspelled authentication field must never silently select anonymous access.
  if (v.size() != 3u + v.has("direct") + v.has("user") + v.has("pass") + v.has("pin")) return false;
  const double port = v["port"].as_number();
  if (!(port >= 1 && port <= 65535) || port != static_cast<int>(port)) return false;
  p.port = static_cast<uint16_t>(port);
  if (v.has("direct") && !v["direct"].is_bool()) return false;
  p.direct = v["direct"].as_bool();
  if (!v["host"].is_string()) return false;
  if (!v["host"].as_string().empty() &&
      (!field(v["host"], p.host, sizeof(p.host)) || !proxy_host(p.host))) return false;
  if (v.has("user") || v.has("pass")) {
    if (!field(v["user"], p.user, sizeof(p.user)) || !field(v["pass"], p.pass, sizeof(p.pass)) ||
        (p.type == WifiProxy::Http && std::strchr(p.user, ':'))) return false;
  }
  if (stored && p.needs_pin()) return field(v["pin"], p.pin, sizeof(p.pin));
  return !v.has("pin");
}

json::Value proxy_json(const WifiProxy& p) {
  auto v = json::Value::object();
  v.set("type", p.type == WifiProxy::Http ? "http" : p.type == WifiProxy::Socks ? "socks5" : "invalid")
      .set("host", p.host).set("port", p.port).set("direct", p.direct);
  if (p.user[0]) v.set("user", p.user).set("pass", p.pass);
  if (p.pin[0]) v.set("pin", p.pin);
  return v;
}
}  // namespace hg
