// POSIX harness for tests/test_wifi_proxy.py. Inherit a connected socket;
// hand it back to the test for TLS only after the portable tunnel succeeds.
#include "hg/proxy_tunnel.hpp"
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>

struct SocketPipe final : hg::ProxyPipe {
  int fd;
  int transfer(bool sending, char* p, size_t n) override {
    return sending ? send(fd, p, n, 0) : recv(fd, p, n, 0);
  }
};

int main(int argc, char** argv) {
  if (argc != 4) return 2;
  SocketPipe io;
  io.fd = std::atoi(argv[1]);
  hg::WifiProxy p{};
  p.type = std::strcmp(argv[2], "http") ? hg::WifiProxy::Socks : hg::WifiProxy::Http;
  if (std::atoi(argv[3])) {
    p.user[0] = 'u';
    p.pass[0] = 'p';
  }
  return hg::open_tunnel(io, p, "gadget.test", 443) ? 1 : 0;
}
