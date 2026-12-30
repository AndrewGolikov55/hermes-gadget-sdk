#include "port_proxy.hpp"

#include <algorithm>
#include <cstring>
#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

namespace hgp {
namespace {
ProxyConnection& get(esp_transport_handle_t t) {
  return *static_cast<ProxyConnection*>(esp_transport_get_context_data(t));
}

// getaddrinfo is not covered by ESP-TLS's TCP timeout. One worker slot
// bounds memory, and a late result cannot be reused by the next network.
struct Lookup {
  enum State { Idle, Running, Complete, Abandoned };
  std::atomic<State> state{Idle};
  char host[97]{};
  char ip[16]{};
} lookup;

void resolve(void*) {
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* reply = nullptr;
  if (!getaddrinfo(lookup.host, nullptr, &hints, &reply) && reply && reply->ai_addr) {
    auto* addr = reinterpret_cast<sockaddr_in*>(reply->ai_addr);
    inet_ntop(AF_INET, &addr->sin_addr, lookup.ip, sizeof(lookup.ip));
  }
  if (reply) freeaddrinfo(reply);
  auto state = Lookup::Running;
  if (!lookup.state.compare_exchange_strong(state, Lookup::Complete)) lookup.state = Lookup::Idle;
  vTaskDelete(nullptr);
}

esp_err_t resolve_proxy(const char* host, char (&ip)[16], const std::atomic<bool>& cancelled) {
  auto state = Lookup::Idle;
  if (!lookup.state.compare_exchange_strong(state, Lookup::Running)) return ESP_ERR_INVALID_STATE;
  std::strcpy(lookup.host, host);  // validated to fit WifiProxy::host
  lookup.ip[0] = 0;
  if (xTaskCreate(resolve, "hg-proxy-dns", 4096, nullptr, 2, nullptr) != pdPASS) {
    lookup.state = Lookup::Idle;
    return ESP_ERR_NO_MEM;
  }
  const auto until = esp_timer_get_time() + 2000000;
  while (lookup.state == Lookup::Running && !cancelled && esp_timer_get_time() < until)
    vTaskDelay(1);
  state = Lookup::Running;
  if (lookup.state.compare_exchange_strong(state, Lookup::Abandoned)) return ESP_ERR_ESP_TLS_CONNECTION_TIMEOUT;
  std::memcpy(ip, lookup.ip, sizeof(ip));
  lookup.state = Lookup::Idle;
  return ip[0] ? ESP_OK : ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME;
}

int ready(int fd, bool write, int ms) {
  if (fd < 0) return -1;
  fd_set fds;
  FD_ZERO(&fds);
  FD_SET(fd, &fds);
  timeval tv{ms / 1000, (ms % 1000) * 1000};
  return select(fd + 1, write ? nullptr : &fds, write ? &fds : nullptr, nullptr, ms < 0 ? nullptr : &tv);
}
int readable(esp_transport_handle_t t, int ms) {
  auto& c = get(t);
  if (c.tls && esp_tls_get_bytes_avail(c.tls) > 0) return 1;
  return ready(c.fd, false, ms);
}
int writable(esp_transport_handle_t t, int ms) { return ready(get(t).fd, true, ms); }
int read_tls(esp_transport_handle_t t, char* buf, int len, int ms) {
  int r = readable(t,ms);
  if (r <= 0) return r;
  r = esp_tls_conn_read(get(t).tls, buf, len);
  if (r == ESP_TLS_ERR_SSL_WANT_READ || r == ESP_TLS_ERR_SSL_WANT_WRITE) return 0;
  return r <= 0 ? -1 : r;
}
int write_tls(esp_transport_handle_t t, const char* buf, int len, int ms) {
  const int r = writable(t,ms);
  return r <= 0 ? r : esp_tls_conn_write(get(t).tls, buf, len);
}
}  // namespace

int ProxyConnection::transfer(bool writing, char* data, size_t len) {
  const int ms = static_cast<int>((deadline - esp_timer_get_time()) / 1000);
  if (ms <= 0 || cancelled || ready(fd,writing,ms) != 1 || cancelled) return -1;
  return writing ? ::send(fd,data,len,0) : ::recv(fd,data,len,0);
}

int ProxyConnection::connect(const char* host, int port, int timeout) {
  // Disable redirects and re-use. Each retry gets its own connection.
  if (tls || cancelled || !hg::proxy_host(host)) return -1;
  auto fail = [&](const char* reason) { stage = reason; return -1; };
  if (profile.type == hg::WifiProxy::Invalid) return fail("Bad profile");
  if (!profile.matches(gateway)) return fail("Gateway changed");
  tls = esp_tls_init();
  if (!tls) return fail("No memory");
  esp_tls_cfg_t cfg{};
  // Leave room for TLS and WebSocket upgrade in the app's 10-second budget.
  cfg.timeout_ms = std::min(timeout, 3500);
  cfg.crt_bundle_attach = esp_crt_bundle_attach;
  const char* addr = profile.host[0] ? profile.host : gateway.c_str();
  esp_tls_error_handle_t error = nullptr;
  esp_tls_get_error_handle(tls,&error);
  char resolved[16]{};
  in_addr numeric{};
  esp_err_t err = *addr ? ESP_OK : ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME;
  if (*addr && inet_pton(AF_INET, addr, &numeric) != 1) {
    stage = "Proxy DNS";
    err = resolve_proxy(addr, resolved, cancelled);
    addr = resolved;
  }
  if (cancelled) return -1;
  if (err == ESP_OK) {
    stage = "Proxy TCP";
    deadline = esp_timer_get_time() + cfg.timeout_ms * 1000LL;
    err = esp_tls_plain_tcp_connect(addr,std::strlen(addr),profile.port,&cfg,error,&fd);
  }
  if (err != ESP_OK) {
    const bool unreachable = err == ESP_ERR_ESP_TLS_CANNOT_RESOLVE_HOSTNAME ||
        err == ESP_ERR_ESP_TLS_FAILED_CONNECT_TO_HOST || err == ESP_ERR_ESP_TLS_CONNECTION_TIMEOUT;
    if (!profile.direct || !unreachable || cancelled) return fail(
        !profile.host[0] && gateway.empty() ? "No gateway" :
        !*addr ? "Proxy DNS failed" : "Proxy offline");
    direct = true;
  } else {
    // ESP-TLS owns fd from here on. Resume at CONNECTING to perform the
    // handshake on this socket with the original server name, never the proxy.
    if (esp_tls_set_conn_sockfd(tls,fd) != ESP_OK) {
      ::close(fd);
      fd = -1;
      return fail("Socket error");
    }
    wifi_ap_record_t ap{};
    if (cancelled || esp_wifi_sta_get_ap_info(&ap) != ESP_OK ||
        ssid != reinterpret_cast<const char*>(ap.ssid)) return fail("Wi-Fi changed");
    stage = "Negotiating";
    if (const auto* problem = hg::open_tunnel(*this,profile,host,port)) return fail(problem);
    if (esp_tls_set_conn_state(tls,ESP_TLS_CONNECTING) != ESP_OK) return fail("TLS setup");
  }
  cfg.timeout_ms = std::min(timeout, 5000);
  stage = "TLS";
  if (cancelled || esp_tls_conn_new_sync(host,std::strlen(host),port,&cfg,tls) != 1 ||
      esp_tls_get_conn_sockfd(tls,&fd) != ESP_OK) return fail("TLS failed");
  stage = "WebSocket";
  return 0;
}

bool ProxyConnection::init(const std::string& url, const char* protocol) {
  if (url.rfind("wss://",0) || url.find_first_of("\r\n") != std::string::npos) return false;
  const size_t path = url.find_first_of("/?",6);
  if (url.substr(6,path-6).find('@') != std::string::npos) return false;
  parent = esp_transport_init();
  if (!parent) return false;
  esp_transport_set_context_data(parent,this);
  esp_transport_set_func(parent,
      [](esp_transport_handle_t t,const char* host,int port,int ms) {return get(t).connect(host,port,ms);},
      read_tls,write_tls,[](esp_transport_handle_t t) {return get(t).close();},
      readable,writable,[](esp_transport_handle_t) {return 0;});
  ws = esp_transport_ws_init(parent);
  if (!ws) return false;
  esp_transport_set_default_port(ws,443);
  esp_transport_ws_config_t cfg{};
  std::string target = path == std::string::npos ? "/" : url.substr(path);
  if (target[0] == '?') target.insert(0,"/");
  cfg.ws_path = target.c_str();
  cfg.sub_protocol = protocol;
  cfg.propagate_control_frames = true;
  return esp_transport_ws_set_config(ws,&cfg) == ESP_OK;
}

std::string ProxyConnection::status() const {
  std::string path = direct ? "Fallback" : profile.type == hg::WifiProxy::Socks ? "SOCKS5" : "HTTP";
  return path + " " + stage.load();
}
int ProxyConnection::close() {
  if (tls) esp_tls_conn_destroy(tls);
  tls = nullptr;
  fd = -1;
  return 0;
}
ProxyConnection::~ProxyConnection() {
  close();
  if (ws) esp_transport_destroy(ws);
  if (parent) esp_transport_destroy(parent);
}
}  // namespace hgp

// IDF 6.1 transport_ws calls this function even on external transports.
// Its stock implementation casts parent data to a private SSL struct.
// Only use that implementation for native socket-backed TCP/SSL parents.
// With our custom parent skip the optional FIN wait after the close frame.
extern "C" int __real_esp_transport_poll_connection_closed(esp_transport_handle_t, int);
extern "C" int __wrap_esp_transport_poll_connection_closed(esp_transport_handle_t t, int ms) {
  if (esp_transport_get_socket(t) < 0) return -1;
  return __real_esp_transport_poll_connection_closed(t, ms);
}
