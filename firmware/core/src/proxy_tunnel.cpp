#include "hg/proxy_tunnel.hpp"

#include <cstring>
#include <string>

#include "hg/crypto.hpp"

namespace hg {
bool ProxyPipe::exact(bool send, char* data, size_t len) {
  while (len) {
    const int n = transfer(send, data, len);
    if (n <= 0 || static_cast<size_t>(n) > len) return false;
    data += n;
    len -= n;
  }
  return true;
}

namespace {
constexpr auto interrupted = "Proxy I/O";
const char* http(ProxyPipe& io, const WifiProxy& p, const char* host, int port) {
  const std::string dest = std::string(host) + ":" + std::to_string(port);
  std::string request = "CONNECT " + dest + " HTTP/1.1\r\nHost: " + dest + "\r\n";
  if (p.user[0]) {
    const std::string pair = std::string(p.user) + ":" + p.pass;
    request += "Proxy-Authorization: Basic " +
        crypto::base64_encode(reinterpret_cast<const uint8_t*>(pair.data()), pair.size()) + "\r\n";
  }
  request += "\r\n";
  if (!io.exact(true, request.data(), request.size())) return interrupted;
  // No TLS bytes until ClientHello. Read only through the end of the header.
  char line[13];
  if (!io.exact(false, line, sizeof(line))) return interrupted;
  if ((std::memcmp(line,"HTTP/1.1 ",9) && std::memcmp(line,"HTTP/1.0 ",9)) ||
      (line[12] != ' ' && line[12] != '\r')) return "Bad HTTP reply";
  if (!std::memcmp(line+9,"407",3)) return "HTTP 407 auth";
  if (std::memcmp(line+9,"200",3)) return "HTTP refused";
  unsigned tail = static_cast<unsigned char>(line[12]);
  for (int i = sizeof(line); i < 4096; ++i) {
    char c;
    if (!io.exact(false,&c,1)) return interrupted;
    tail = (tail << 8) | static_cast<unsigned char>(c);
    if (tail == 0x0d0a0d0a) return nullptr;
  }
  return "HTTP header too long";
}

const char* socks(ProxyPipe& io, const WifiProxy& p, const char* host, int port) {
  const char method = p.user[0] ? 2 : 0;
  char b[264] = {5,1,method};
  if (!io.exact(true,b,3) || !io.exact(false,b,2)) return interrupted;
  if (b[0] != 5 || b[1] != method) return "SOCKS auth method";
  if (method) {
    const auto u = std::strlen(p.user), pw = std::strlen(p.pass);
    b[0] = 1;
    b[1] = static_cast<char>(u);
    std::memcpy(b+2,p.user,u);
    b[2+u] = static_cast<char>(pw);
    std::memcpy(b+3+u,p.pass,pw);
    if (!io.exact(true,b,3+u+pw) || !io.exact(false,b,2)) return interrupted;
    if (b[0] != 1 || b[1] != 0) return "SOCKS auth failed";
  }
  const auto n = std::strlen(host);
  b[0] = 5; b[1] = 1; b[2] = 0; b[3] = 3;
  b[4] = static_cast<char>(n);
  std::memcpy(b+5,host,n);
  b[n+5] = static_cast<char>(port >> 8);
  b[n+6] = static_cast<char>(port);
  if (!io.exact(true,b,n+7) || !io.exact(false,b,4)) return interrupted;
  if (b[0] != 5 || b[1] || b[2]) return "SOCKS refused";
  unsigned len = b[3] == 1 ? 4 : b[3] == 4 ? 16 : 0;
  if (b[3] == 3) {
    if (!io.exact(false,b,1)) return interrupted;
    len = static_cast<unsigned char>(b[0]);
  }
  if (!len) return "Bad SOCKS reply";
  return io.exact(false,b,len+2) ? nullptr : interrupted;
}
}  // namespace

const char* open_tunnel(ProxyPipe& io, const WifiProxy& p, const char* host, int port) {
  if (!host || !proxy_host(host) || port < 1 || port > 65535) return "Bad destination";
  if (p.type == WifiProxy::Http) return http(io,p,host,port);
  if (p.type == WifiProxy::Socks) return socks(io,p,host,port);
  return "Bad proxy";
}
}  // namespace hg
