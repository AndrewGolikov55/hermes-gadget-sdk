#include <map>
#include <string>

#include "check.hpp"
#include "hg/console_args.hpp"
#include "hg/json.hpp"
#include "hg/wifi_networks.hpp"

namespace {

struct MemoryStorage : hg::Storage {
  std::map<std::string, std::string> kv;
  bool full = false;
  std::optional<std::string> get(std::string_view key) override {
    auto it = kv.find(std::string(key));
    if (it == kv.end()) return std::nullopt;
    return it->second;
  }
  bool set(std::string_view key, std::string_view value) override {
    if (full) return false;
    kv[std::string(key)] = std::string(value);
    return true;
  }
  void erase(std::string_view key) override { kv.erase(std::string(key)); }
};

std::string names(const hg::WifiNetworks& n) {
  std::string out;
  for (const auto& w : n.all()) out += (out.empty() ? "" : ",") + w.ssid + (w.tested ? "*" : "");
  return out;
}

}  // namespace

TEST("wifi networks: the one network from before the list is kept, tested") {
  MemoryStorage s;
  s.kv = {{"wifi_ssid", "Home"}, {"wifi_pass", "password1"}};
  auto n = hg::WifiNetworks::load(s);
  CHECK(n.dirty());
  CHECK_EQ(names(n), std::string("Home*"));
  CHECK_EQ(n.all()[0].password, std::string("password1"));
  CHECK(n.save(s));
  CHECK(!hg::WifiNetworks::load(s).dirty());
}

TEST("wifi networks: nothing saved loads empty and writes nothing") {
  MemoryStorage s;
  auto n = hg::WifiNetworks::load(s);
  CHECK(n.empty());
  CHECK(!n.dirty());
}

TEST("wifi networks: the first network is mirrored into wifi_ssid and wifi_pass") {
  MemoryStorage s;
  hg::WifiNetworks n;
  CHECK(n.add("Home", "password1") == hg::WifiNetworks::Added::Added);
  CHECK(n.add("Phone", "") == hg::WifiNetworks::Added::Added);
  CHECK(n.save(s));
  CHECK_EQ(s.kv["wifi_ssid"], std::string("Home"));
  CHECK_EQ(s.kv["wifi_pass"], std::string("password1"));
  CHECK(n.move_first("Phone"));
  CHECK(n.save(s));
  CHECK_EQ(s.kv["wifi_ssid"], std::string("Phone"));
  CHECK(!s.kv.count("wifi_pass"));  // open network
  CHECK(n.forget("Phone") && n.forget("Home"));
  CHECK(n.save(s));
  CHECK(!s.kv.count("wifi_ssid"));
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string(""));
}

TEST("wifi networks: set wifi_ssid puts a network first and keeps the others") {
  MemoryStorage s;
  hg::WifiNetworks n;
  n.add("Home", "password1");
  n.add("Office", "password2");
  n.joined("Home");
  n.save(s);
  s.kv["wifi_ssid"] = "Cafe";  // old firmware, or `set wifi_ssid`, then `set wifi_pass`
  s.kv["wifi_pass"] = "password3";
  auto loaded = hg::WifiNetworks::load(s);
  CHECK(loaded.dirty());
  CHECK_EQ(names(loaded), std::string("Cafe,Home*,Office"));
  // A saved network named again keeps its tested mark only with the same password.
  s.kv["wifi_ssid"] = "Home";
  s.kv["wifi_pass"] = "password1";
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string("Home*,Office"));
  s.kv["wifi_pass"] = "changed!";
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string("Home,Office"));
}

TEST("wifi networks: erasing wifi_ssid forgets the first network") {
  MemoryStorage s;
  hg::WifiNetworks n;
  n.add("Home", "password1");
  n.add("Office", "password2");
  n.save(s);
  s.kv.erase("wifi_ssid");
  auto loaded = hg::WifiNetworks::load(s);
  CHECK(loaded.dirty());
  CHECK_EQ(names(loaded), std::string("Office"));
  loaded.save(s);
  CHECK_EQ(s.kv["wifi_ssid"], std::string("Office"));
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string("Office"));
}

TEST("wifi networks: a damaged list falls back to the mirrored first network") {
  MemoryStorage s;
  s.kv = {{"wifi_nets", "[{\"ssid\":"}, {"wifi_ssid", "Home"}, {"wifi_pass", "password1"}};
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string("Home"));
  s.kv["wifi_nets"] = R"([{"ssid":"Home","pass":"password1"},{"ssid":""},{"ssid":"Home"},7,{"ssid":"Office"}])";
  CHECK_EQ(names(hg::WifiNetworks::load(s)), std::string("Home,Office"));
}

TEST("wifi networks: at most five, and a sixth is refused") {
  hg::WifiNetworks n;
  for (int i = 0; i < 5; ++i) CHECK(n.add("Net" + std::to_string(i), "") == hg::WifiNetworks::Added::Added);
  CHECK(n.add("Net5", "") == hg::WifiNetworks::Added::Full);
  CHECK_EQ(n.size(), size_t(5));
  // Saving again with a new password updates in place and needs a new test.
  n.joined("Net3");
  CHECK(n.add("Net3", "password9") == hg::WifiNetworks::Added::Updated);
  CHECK_EQ(names(n), std::string("Net3,Net0,Net1,Net2,Net4"));
  CHECK(n.add("Net3", "password9") == hg::WifiNetworks::Added::Unchanged);
  // The setup page's network goes first even when the list is full; the last one drops.
  n.put_first("Setup", "password8", true);
  CHECK_EQ(names(n), std::string("Setup*,Net3,Net0,Net1,Net2"));
}

TEST("wifi networks: joining moves a network first once and marks it tested") {
  hg::WifiNetworks n;
  n.add("Home", "password1");
  n.add("Phone", "password2");
  CHECK(n.joined("Phone"));
  CHECK_EQ(names(n), std::string("Phone*,Home"));
  CHECK(!n.joined("Phone"));  // nothing to save on the next reconnect
  CHECK(!n.joined("Elsewhere"));
}

TEST("wifi networks: a list that can't be saved leaves the mirror alone") {
  MemoryStorage s;
  s.kv = {{"wifi_ssid", "Home"}};
  hg::WifiNetworks n;
  n.add("Other", "");
  s.full = true;
  CHECK(!n.save(s));
  CHECK_EQ(s.kv["wifi_ssid"], std::string("Home"));
}

TEST("wifi networks: names and passwords follow the setup page's rules") {
  CHECK(hg::wifi_network_error("Home", "").empty());
  CHECK(hg::wifi_network_error("Home", "12345678").empty());
  CHECK(hg::wifi_network_error("Home", std::string(64, 'a')).empty());
  CHECK(!hg::wifi_network_error("", "12345678").empty());
  CHECK(!hg::wifi_network_error(std::string(33, 'n'), "").empty());
  CHECK(!hg::wifi_network_error("Home", "short").empty());
  CHECK(!hg::wifi_network_error("Home", std::string(64, 'z')).empty());
  CHECK(!hg::wifi_network_error("Home", "tab\tin password").empty());
}

TEST("console args: split like ESP-IDF's console, and quote_arg round-trips") {
  using V = std::vector<std::string>;
  CHECK(hg::split_args("add  Home   secret") == V({"add", "Home", "secret"}));
  CHECK(hg::split_args(R"(add "My Home" "pass word")") == V({"add", "My Home", "pass word"}));
  CHECK(hg::split_args(R"(add "" a\ b\"c d\\e)") == V({"add", "", "a b\"c", "d\\e"}));
  CHECK(hg::split_args(R"(x"y" "a"b)") == V({"x\"y\"", "a", "b"}));
  CHECK(hg::split_args(R"("unterminated)") == V({"unterminated"}));
  for (std::string value : {"", "plain", "two  spaces", R"(q"u\o"te\)", " edge "})
    CHECK(hg::split_args(hg::quote_arg(value)) == V({value}));
}

#include "hg/setup.hpp"

TEST("proxy: reject invalid port and header injection, retain on legacy setup, clear explicitly") {
  MemoryStorage s;
  hg::WifiCredentials c;
  std::string error;
  auto parse = [&](std::string extra) {
    return hg::parse_wifi_setup(R"({"nonce":"n","ssid":"mobile","password":"password","server":"wss://example.org/gadget")" + extra + "}", "n", c, error);
  };
  CHECK(!parse(R"(,"proxy":{"type":"http","host":"localhost","port":65536})"));
  CHECK(!parse(R"(,"proxy":{"type":"http","host":"test\r\nx","port":443})"));
  CHECK(!parse(R"(,"proxy":{"type":"http","host":"","port":80,"user":"u"})"));
  hg::WifiNetworks n;
  n.put_first("mobile","password",true);
  CHECK(parse(R"(,"proxy":{"type":"http","host":"proxy.test","port":10808,"user":"u","pass":"pw","direct":true})"));
  CHECK(n.save_setup(s,c));
  n = hg::WifiNetworks::load(s);
  n.put_first("home","password",true);
  CHECK(n.save(s));
  n = hg::WifiNetworks::load(s);
  n.put_first("mobile","password",true);
  CHECK(parse(""));
  CHECK(n.save_setup(s,c));
  CHECK(s.kv["wifi_nets"].find("proxy.test") != std::string::npos);
  CHECK(parse(R"(,"proxy":{"type":"off"})"));
  s.full = true;
  CHECK(!n.save_setup(s,c));
  CHECK(s.kv["wifi_nets"].find("proxy.test") != std::string::npos);
  s.full = false;
  CHECK(n.save_setup(s,c));
  CHECK(s.kv["wifi_nets"].find("proxy.test") == std::string::npos);
}

#include "hg/proxy_tunnel.hpp"

namespace {
struct FakePipe : hg::ProxyPipe {
  std::string readbuf, written;
  int transfer(bool send, char* data, size_t len) override {
    if (!len) return -1;
    if (send) written += *data;
    else if (readbuf.empty()) return -1;
    else { *data = readbuf[0]; readbuf.erase(0,1); }
    return 1;
  }
};
}
TEST("proxy: split HTTP responses and credentials stay in CONNECT") {
  FakePipe io;
  hg::WifiProxy p{hg::WifiProxy::Http,true,10808,"host","u","p"};
  io.readbuf = "HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\nTLS";
  CHECK(!hg::open_tunnel(io,p,"server.test",443));
  CHECK_EQ(io.readbuf,std::string("TLS"));
  CHECK_EQ(io.written,std::string("CONNECT server.test:443 HTTP/1.1\r\nHost: server.test:443\r\nProxy-Authorization: Basic dTpw\r\n\r\n"));
  io.readbuf = "HTTP/1.1 407 Auth\r\n\r\n";
  CHECK_EQ(std::string(hg::open_tunnel(io,p,"server.test",443)),std::string("HTTP 407 auth"));
  io.readbuf = "HTTP/1.1 200 OK\r\n";
  CHECK(hg::open_tunnel(io,p,"server.test",443));
  CHECK(hg::open_tunnel(io,p,"bad\r\nx",443));
}
TEST("proxy: SOCKS5 requires the selected auth and consumes only the bind reply") {
  FakePipe io;
  hg::WifiProxy p{hg::WifiProxy::Socks,true,10808,"","a","b","192.0.2.1"};
  CHECK(p.matches("192.0.2.1"));
  CHECK(!p.matches("192.0.2.2"));
  io.readbuf = std::string("\5\2\1\0\5\0\0\3\1x\0\0",12)+"TLS";
  CHECK(!hg::open_tunnel(io,p,"x",443));
  CHECK_EQ(io.written,std::string("\5\1\2\1\1a\1b\5\1\0\3\1x\1\273",16));
  CHECK_EQ(io.readbuf,std::string("TLS"));
  for (auto data : {std::string("\5\0",2),std::string("\5\2\1\1",4),std::string("\5\2\1",3)}) {
    io.readbuf=data;
    CHECK(hg::open_tunnel(io,p,"x",443));
  }
}

TEST("proxy: damaged storage cannot turn the legacy mirror into a direct route") {
  MemoryStorage s;
  s.kv = {{"wifi_ssid","mobile"},{"wifi_pass","testwifi"},{"wifi_nets",R"([{"ssid":"mobile","proxy":)"}};
  auto nets = hg::WifiNetworks::load(s);
  CHECK_EQ(nets.size(), size_t(1));
  CHECK(nets.all()[0].proxy.type == hg::WifiProxy::Invalid);
}

TEST("proxy: a malformed host and unauthenticated profile fields are rejected") {
  hg::WifiProxy p;
  hg::json::Value v;
  CHECK(hg::json::parse(R"({"type":"http","host":"host","port":80,"password":"ignored"})",v));
  CHECK(!hg::parse_proxy(v,p));
  CHECK(hg::json::parse(R"({"type":"http","host":"999.0.0.1","port":80})",v));
  CHECK(!hg::parse_proxy(v,p));
}

TEST("proxy: profile follows a network through repeated joins and forget") {
  MemoryStorage s;
  hg::WifiNetworks nets;
  hg::WifiProxy p{hg::WifiProxy::Socks,false,10808,"proxy.test"};
  for (auto ssid : {"a","b","c","d","e"}) {
    nets.add(ssid,"password");
    CHECK(nets.set_proxy(ssid,p));
    ++p.port;
  }
  CHECK(nets.joined("c"));
  CHECK(nets.save(s));
  nets = hg::WifiNetworks::load(s);
  CHECK_EQ(nets.all().front().proxy.port,10810);
  CHECK(nets.forget("b"));
  CHECK(nets.save(s));
  CHECK(s.kv["wifi_nets"].find("10809") == std::string::npos);
}

TEST("proxy: retaining a saved profile still requires WSS and protected gateway Wi-Fi") {
  MemoryStorage s;
  hg::WifiNetworks n;
  n.add("mobile","password");
  hg::WifiProxy p{hg::WifiProxy::Socks,false,10808,"","u","p","192.0.2.1"};
  CHECK(n.set_proxy("mobile",p));
  CHECK(n.save(s));
  const auto before = s.kv;
  hg::WifiCredentials insecure{"mobile","password","ws://example.org/gadget"};
  CHECK(!n.save_setup(s,insecure));
  CHECK(s.kv == before);
  n.put_first("mobile","",true);
  hg::WifiCredentials open{"mobile","","wss://example.org/gadget"};
  CHECK(!n.save_setup(s,open));
  CHECK(s.kv == before);
}
