#include "check.hpp"
#include "hg/files.hpp"
#include "hg/crypto.hpp"
#include <filesystem>
#include <fstream>
#include <unistd.h>

using namespace hg;
namespace fs = std::filesystem;
namespace {
using J = json::Value;
using S = std::string;
S hash(const S& s) {
  crypto::Sha256 h;
  h.update(s);
  auto d = h.finish();
  return crypto::hex(d.data(), d.size());
}
struct Card : FileVolume {
  char dir[32] = "/tmp/hg-test-XXXXXX";
  S card = "test-card", log, occupied;
  Files files{*this};
  FileMode mode = FileMode::Full;
  std::function<void()> released;
  bool locked = false, fail = false;
  Card() {
    if (!mkdtemp(dir)) std::abort();
  }
  ~Card() {
    CHECK(!locked);
    fs::remove_all(dir);
  }
  const char* root() const override { return dir; }
  void lock() override {
    CHECK(!locked);
    locked = true;
  }
  void unlock() override {
    locked = false;
    if (released) released();
  }
  S identity() override {
    CHECK(locked);
    return card;
  }
  J capacity() override { return J().set("fs", "FAT").set("free", "500000"); }
  bool busy(const S& name) override { return !occupied.empty() && name == dir + occupied; }
  S journal() override { return log; }
  bool journal(const S& s) override {
    if (fail) return false;
    log = s;
    return true;
  }
  FileReply call(S op, J args = J::object(), S data = "") {
    return files.run({mode, op, args, {data.begin(), data.end()}});
  }
  S read(S path) {
    std::ifstream in(dir + path);
    return {std::istreambuf_iterator<char>(in), {}};
  }
};
J path(S name) { return J().set("path", name); }
J pair(S src, S dst) { return J().set("source", src).set("destination", dst); }

TEST("Files: explicit scope, strict arguments and both path boundaries") {
  Card c;
  CHECK_EQ(c.call("storage.delete", path("/")).error, "invalid_path");
  c.mode = FileMode::Disabled;
  CHECK_EQ(c.call("storage.status").error, "disabled");
  c.mode = FileMode::ReadOnly;
  CHECK_EQ(c.call("storage.write", path("/test").set("text", "bad")).error, "read_only");
  CHECK(c.call("storage.status").result["ready"].as_bool());
  c.mode = FileMode::Sandbox;
  CHECK(c.call("storage.list", path("/")).error.empty());
  CHECK(!fs::exists(S(c.dir) + "/Hermes"));
  CHECK(c.call("storage.mkdir", path("/a/b").set("parents", true)).error.empty());
  CHECK(fs::exists(S(c.dir) + "/Hermes/a/b"));
  CHECK(c.call("storage.write", path("/a/b/c").set("text", "abc")).error.empty());
  CHECK_EQ(c.call("storage.write", path("/a/b/c").set("text", "d")).error, "exists");
  CHECK(!c.call("storage.delete", path("/a").set("recursive", "true")).error.empty());
  CHECK(!c.call("storage.delete", path("/a").set("recursive", false).set("x", 1)).error.empty());
  CHECK(!c.call("storage.move", pair("/a", "/a/b/x")).error.empty());
  fs::create_directory_symlink(c.dir, S(c.dir) + "/Hermes/link");
  for (S bad : {"//", "a", "/a/..", "/a/b/.", "/a:b", "/a\\b", "/x. ", "/link/a", "/LONGNA~1"}) {
    CHECK_EQ(c.call("storage.copy", pair("/a/b/c", bad)).error, "invalid_path");
    CHECK_EQ(c.call("storage.stat", path(bad)).error, "invalid_path");
  }
  CHECK_EQ(c.read("/Hermes/a/b/c"), "abc");
}

TEST("Files: UTF-8 bytes, copy and replacement") {
  Card c;
  auto a = path("/Отчёт 1");
  S text(2047, 'a');
  CHECK(c.call("storage.write", J(a).set("text", text)).error.empty());
  CHECK(c.call("storage.append", J(a).set("text", "ё")).error.empty());
  auto r = c.call("storage.read", a);
  CHECK_EQ(r.result["text"].as_string(), text);
  CHECK_EQ(r.result["offset"].as_string(), "2047");
  CHECK_EQ(c.call("storage.read", J(a).set("offset", "2047")).result["text"].as_string(), "ё");
  CHECK(!c.call("storage.read", J(a).set("offset", 2048)).error.empty());
  CHECK_EQ(c.call("storage.checksum", a).result["sha256"].as_string(), hash(text + "ё"));
  CHECK(c.call("storage.copy", pair("/Отчёт 1", "/copy")).error.empty());
  CHECK(c.call("storage.move", pair("/copy", "/moved")).error.empty());
  CHECK_EQ(c.read("/moved"), text + "ё");
  c.fail = true;
  CHECK(!c.call("storage.write", J(a).set("text", "new").set("overwrite", true)).error.empty());
  CHECK_EQ(c.read("/Отчёт 1"), text + "ё");
  c.fail = false;
  CHECK(c.call("storage.write", J(a).set("text", "new").set("overwrite", true)).error.empty());
  CHECK_EQ(c.read("/Отчёт 1"), "new");
}
TEST("Files: pages and invalidation") {
  Card c;
  for (int i = 0; i < 35; ++i) std::ofstream(S(c.dir) + "/file" + std::to_string(i));
  auto page = c.call("storage.list", path("/")).result;
  CHECK_EQ(page["entries"].size(), 32u);
  auto next = path("/").set("cursor", page["cursor"]);
  CHECK_EQ(c.call("storage.list", next).result["entries"].size(), 3u);
  CHECK_EQ(c.call("storage.find", path("/").set("pattern", "file?")).result["entries"].size(), 10u);
  CHECK(c.call("storage.delete", path("/file1")).error.empty());
  CHECK(!c.call("storage.list", next).error.empty());
}
}  // namespace

namespace {
J offer(S data, char id = 'a', S p = "/target") {
  return path(p)
      .set("job", S(32, id))
      .set("direction", "upload")
      .set("stream", 1)
      .set("card", "")
      .set("prefix", hash(""))
      .set("offset", "0")
      .set("overwrite", false)
      .set("size", std::to_string(data.size()))
      .set("sha256", hash(data));
}

TEST("Files: binary roundtrip, lost ACK, disconnection and duplicate publication") {
  for (int length : {0, 1, 4095, 4096, 4097}) {
    Card c;
    S data(length, '\0');
    if (length) data[length - 1] = '\xff';
    J a = offer(data);
    auto start = c.call("@open", a);
    CHECK(start.error.empty());
    a.set("card", start.result["card"]);
    for (int at = 0; at < length; at += 4096) {
      S part = data.substr(at, 4096);
      a.set("limit", part.size());
      CHECK(c.call("@write", a, part).error.empty());
      CHECK(!fs::exists(c.dir + S("/target")));
      CHECK(!c.call("@write", a, part).error.empty());
      // Simulate an MCU reset before the peer gets its ACK.
      Files fresh(c);
      CHECK(fresh.run({c.mode, "@open", a, {}}).error.empty());
      CHECK(fresh.run({c.mode, "@write", a, {part.begin(), part.end()}}).error.empty());
      a.set("offset", std::to_string(at + part.size())).set("prefix", hash(data.substr(0, at + part.size())));
      CHECK(c.call("@open", a).error.empty());
    }
    CHECK(c.call("@finish", a).error.empty());
    CHECK_EQ(c.read("/target"), data);
    CHECK(c.call("@open", a).result["done"].as_bool());
    CHECK(!c.call("@finish", a).error.empty());
    c.mode = FileMode::ReadOnly;
    J b = path("/target")
              .set("job", S(32, 'b'))
              .set("direction", "download")
              .set("card", "")
              .set("offset", "0")
              .set("prefix", hash(""));
    auto ready = c.call("@open", b);
    CHECK(ready.error.empty());
    CHECK_EQ(ready.result["sha256"].as_string(), hash(data));
    for (const auto& m : ready.result.members()) b.set(m.first, m.second);
    S received;
    for (int at = 0; at < length; at += 4096) {
      b.set("limit", std::min(4096, length - at));
      auto r = c.call("@read", b);
      CHECK(r.error.empty());
      received.append(r.data.begin(), r.data.end());
      b.set("offset", std::to_string(received.size()));
    }
    CHECK_EQ(received, data);
    CHECK(c.call("@finish", b).error.empty());
  }
}

TEST("Files: cancellation, checksum, absence and card identity") {
  Card c;
  auto a = offer("abc");
  auto open = c.call("@open", a);
  CHECK(open.error.empty());
  a.set("card", open.result["card"]).set("limit", 3);
  c.card = "second-card";
  CHECK_EQ(c.call("@write", a, "abc").error, "card_changed");
  c.card = "test-card";
  CHECK(c.call("@write", a, "bad").error.empty());
  a.set("offset", "3");
  CHECK_EQ(c.call("@finish", a).error, "checksum_mismatch");
  CHECK(!fs::exists(c.dir + S("/target")));
  CHECK(c.call("@cancel", a).error.empty());
  CHECK(c.call("@cancel", a).error.empty());
  CHECK_EQ(c.call("@open", a).error, "cancelled");
  CHECK(fs::is_empty(c.dir));
  c.card = "";
  CHECK(!c.call("storage.status").result["present"].as_bool());
  CHECK_EQ(c.call("storage.stat", path("/")).error, "no_card");
}

TEST("Files: never publish over changed destination and never erase substituted data") {
  Card c;
  std::ofstream(c.dir + S("/target")) << "old";
  auto a = offer("abc").set("overwrite", true);
  auto open = c.call("@open", a);
  CHECK(open.error.empty());
  a.set("card", open.result["card"]).set("limit", 3);
  CHECK(c.call("@write", a, "abc").error.empty());
  std::ofstream(c.dir + S("/target")) << "changed";
  a.set("offset", "3");
  CHECK_EQ(c.call("@finish", a).error, "source_changed");
  CHECK_EQ(c.read("/target"), "changed");
  for (const auto& f : fs::directory_iterator(c.dir))
    if (f.path().extension() == ".tmp") std::ofstream(f.path()) << "substitute";
  CHECK_EQ(c.call("@cancel", a).error, "source_changed");
  for (const auto& f : fs::directory_iterator(c.dir))
    if (f.path().extension() == ".tmp") CHECK_EQ(c.read("/" + f.path().filename().string()), "substitute");
}

TEST("Files: interruption between renames can only recover the verified original") {
  Card c;
  std::ofstream(c.dir + S("/target")) << "old";
  auto a = offer("abc").set("overwrite", true);
  CHECK(c.call("@open", a).error.empty());
  S tmp;
  for (const auto& f : fs::directory_iterator(c.dir))
    if (f.path().extension() == ".tmp") tmp = f.path();
  if (tmp.empty()) {
    CHECK(false);
    return;
  }
  S bak = tmp.substr(0, tmp.size() - 4) + ".bak";
  fs::rename(c.dir + S("/target"), bak);
  std::ofstream(tmp) << "abc";
  J j;
  CHECK(json::parse(c.log, j));
  c.log = j.set("stage", "publish").dump();
  c.mode = FileMode::ReadOnly;
  CHECK_EQ(c.call("@recover").error, "read_only");
  CHECK(fs::exists(bak));
  c.mode = FileMode::Full;
  std::ofstream(bak) << "bad";
  CHECK_EQ(c.call("@recover").error, "source_changed");
  CHECK(fs::exists(bak));
  std::ofstream(bak) << "old";
  CHECK(c.call("@recover").error.empty());
  CHECK_EQ(c.read("/target"), "old");
  CHECK(!fs::exists(tmp));
  CHECK(!fs::exists(bak));
}

TEST("Files: cancellation and card changes release the bus between blocks") {
  Card c;
  std::ofstream(c.dir + S("/big")) << S(5000, 'x');
  c.released = [&] { c.card = "other"; };
  CHECK_EQ(c.call("storage.copy", pair("/big", "/dst")).error, "card_changed");
  CHECK(!fs::exists(c.dir + S("/dst")));
  c.released = [&] { c.files.cancelled = true; };
  CHECK_EQ(c.call("storage.checksum", path("/big")).error, "cancelled");
}

TEST("Files: recursive delete is explicit and reports actual count") {
  Card c;
  CHECK(c.call("storage.mkdir", path("/a/b/c").set("parents", true)).error.empty());
  CHECK(!c.call("storage.delete", path("/a")).error.empty());
  auto r = c.call("storage.delete", path("/a").set("recursive", true));
  CHECK(r.error.empty());
  CHECK_EQ(r.result["deleted"].as_int(), 3);
  CHECK(fs::is_empty(c.dir));
}
}  // namespace

namespace {
TEST("Files: an ancestor replaced while the bus was released cannot redirect a copy") {
  Card c;
  c.mode = FileMode::Sandbox;
  CHECK(c.call("storage.mkdir", path("/dir")).error.empty());
  S base = c.dir;
  std::ofstream(base + "/Hermes/dir/src") << S(5000, 'x');
  std::ofstream(base + "/src") << S(5000, 'y');
  bool changed = false;
  c.released = [&] {
    if (!changed) {
      fs::rename(base + "/Hermes/dir", base + "/Hermes/safe");
      fs::create_directory_symlink(base, base + "/Hermes/dir");
      changed = true;
    }
  };
  CHECK_EQ(c.call("storage.copy", pair("/dir/src", "/copy")).error, "invalid_path");
  CHECK(!fs::exists(base + "/Hermes/copy"));
  CHECK_EQ(c.read("/src"), S(5000, 'y'));
}

TEST("Files: partial deletion, busy descendants and byte limits") {
  Card c;
  CHECK(c.call("storage.mkdir", path("/tree")).error.empty());
  for (int i = 0; i < 70; ++i) std::ofstream(S(c.dir) + "/tree/" + std::to_string(i));
  c.occupied = "/tree";
  CHECK_EQ(c.call("storage.delete", path("/tree").set("recursive", true)).error, "busy");
  c.occupied.clear();
  c.released = [&] { c.files.cancelled = true; };
  auto r = c.call("storage.delete", path("/tree").set("recursive", true));
  CHECK_EQ(r.error, "cancelled");
  CHECK(r.result["deleted"].as_int() > 0 && r.result["deleted"].as_int() < 70);
  c.files.cancelled = false;
  c.released = {};
  auto rest = c.call("storage.delete", path("/tree").set("recursive", true));
  CHECK(rest.error.empty());
  CHECK_EQ(r.result["deleted"].as_int() + rest.result["deleted"].as_int(), 71);
  CHECK_EQ(c.call("storage.write", path("/n").set("text", S(2049, 'x'))).error, "too_large");
  CHECK_EQ(c.call("storage.stat", path(S("/n\0z", 4))).error, "invalid_path");
  CHECK_EQ(c.call("storage.stat", path(S("/\xc0\x80", 3))).error, "invalid_path");
  CHECK_EQ(c.call("storage.stat", path("/" + S(256, 'x'))).error, "invalid_path");
  CHECK_EQ(c.call("storage.list", path("/").set("limit", 32.5)).error, "invalid_args");
  CHECK_EQ(c.call("storage.find", path("/").set("pattern", "*").set("depth", 17)).error, "invalid_args");
  CHECK_EQ(c.call("@open", offer("").set("size", "500001")).error, "no_space");
  CHECK_EQ(c.call("@open", offer("").set("size", "18446744073709551616")).error, "invalid_args");
  CHECK(fs::is_empty(c.dir));
}

TEST("Files: no card changes on revocation and deferred cleanup on reinsertion") {
  Card c;
  J a = offer("abc");
  CHECK(c.call("@open", a).error.empty());
  a.set("card", c.card).set("limit", 1);
  CHECK(c.call("@write", a, "a").error.empty());
  c.card.clear();
  CHECK(c.call("@cancel", a).error.empty());
  c.card = "test-card";
  c.mode = FileMode::ReadOnly;
  CHECK_EQ(c.call("@recover").error, "read_only");
  CHECK(c.call("storage.status").result["recovery_pending"].as_bool());
  CHECK(!fs::is_empty(c.dir));
  c.mode = FileMode::Full;
  CHECK(c.call("@recover").error.empty());
  CHECK(fs::is_empty(c.dir));
  CHECK(!c.call("storage.status").result["recovery_pending"].as_bool());
  CHECK_EQ(c.call("@open", a).error, "cancelled");
}
}  // namespace

namespace {
TEST("Files: reboot and cancellation preserve unverified data and release the journal") {
  Card c;
  J a = offer("abc");
  CHECK(c.call("@open", a).error.empty());
  a.set("card", c.card).set("limit", 1);
  CHECK(c.call("@write", a, "a").error.empty());
  auto tmp = fs::directory_iterator(c.dir)->path();
  Files rebooted(c);
  rebooted.run({c.mode, "@cancel", a, {}});
  CHECK(fs::exists(tmp));
  CHECK(c.call("storage.status").result["recovery_pending"].as_bool());
  CHECK(c.call("storage.write", path("/independent").set("text", "ok")).error.empty());
  CHECK(fs::exists(tmp));
  CHECK_EQ(c.read("/independent"), "ok");
}
}
