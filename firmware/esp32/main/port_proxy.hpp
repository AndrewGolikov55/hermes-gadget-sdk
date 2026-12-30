#pragma once
#include <atomic>
#include <string>
#include "esp_transport_ws.h"
#include "esp_tls.h"
#include "hg/proxy_tunnel.hpp"

namespace hgp {
// Per-client state. Owned by the app until the client is handed to hg-ws-tx.
// Once handed off, only that task can dispose of the external transport.
struct ProxyConnection final : hg::ProxyPipe {
  hg::WifiProxy profile;
  std::string gateway, ssid;
  esp_transport_handle_t parent = nullptr, ws = nullptr;
  esp_tls_t* tls = nullptr;
  int fd = -1;
  int64_t deadline = 0;
  std::atomic<const char*> stage{"Connecting"};
  std::atomic<bool> direct{false}, cancelled{false};

  ~ProxyConnection();
  bool init(const std::string& url, const char* protocol);
  int connect(const char* host, int port, int timeout);
  int transfer(bool send, char* data, size_t len) override;
  std::string status() const;
  int close();
};
}  // namespace hgp
