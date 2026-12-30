#pragma once
#include "hg/wifi_proxy.hpp"

namespace hg {
// The port enforces one deadline across all short transfers.
struct ProxyPipe {
  virtual int transfer(bool send, char* data, size_t len) = 0;
  bool exact(bool send, char* data, size_t len);
};

// Returns a safe diagnostic on failure, nullptr once the next byte belongs to TLS.
const char* open_tunnel(ProxyPipe& pipe, const WifiProxy& profile, const char* host, int port);
}  // namespace hg
