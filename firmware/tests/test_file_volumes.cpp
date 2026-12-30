#include "check.hpp"
#include "sim_files.hpp"
#include "port_files.hpp"
#include <chrono>
#include <memory>
#include <thread>
using namespace std::chrono_literals;

namespace {
hg::FileRequest request(const char* action) {
  hg::FileRequest r;
  r.name = action;
  r.mode = hg::FileMode::Full;
  r.args = hg::json::Value::object();
  if (r.name != "storage.status") r.args.set("path", "/тест пробел.txt");
  if (r.name == "storage.write") r.args.set("text", "abc");
  return r;
}

hg::FileReply wait_reply(hg::FileWorker& worker) {
  hg::FileReply reply;
  for (int i = 0; i < 3000; ++i) {
    if (worker.poll(reply)) return reply;
    std::this_thread::sleep_for(1ms);
  }
  CHECK(false);
  return reply;
}
}

TEST("Cardputer: open outbox files pin the mount and their ancestors only") {
  hgp::CardUsers users;
  CHECK_EQ(users.max_files, 3);
  CHECK(!users.open());
  users.file = "/outbox/HGOUTBOX/123456789ABCDEF0.Q";
  CHECK(users.open());
  CHECK(users.busy("/outbox"));
  CHECK(users.busy("/outbox/hgoutbox"));
  CHECK(users.busy("/outbox/HGOUTBOX/123456789abcdef0.q"));
  CHECK(!users.busy("/outbox/HGOUTBOX/123456789ABCDEF0.T"));
  CHECK(!users.busy("/outbox/HGOUT"));
  users.file.clear();
  users.scanning = true;
  CHECK(users.busy("/outbox/HGOUTBOX"));
  users.scanning = false;
  CHECK(!users.busy("/outbox/HGOUTBOX"));
  CHECK(!users.open());
}

TEST("simulator: private volumes survive reinsertion but not replacement") {
  std::unique_ptr<hg::SimFiles> a(hg::sim_files()), b(hg::sim_files());
  CHECK(a && b);
  if (!a || !b) return;
  CHECK(a->submit(request("storage.write")));
  CHECK(wait_reply(*a).error.empty());
  CHECK(b->submit(request("storage.read")));
  CHECK_EQ(wait_reply(*b).error, "not_found");
  a->media(0, 0, false);
  CHECK(a->submit(request("storage.read")));
  CHECK_EQ(wait_reply(*a).error, "no_card");
  a->media(2, 0, false);
  CHECK(a->submit(request("storage.read")));
  CHECK_EQ(wait_reply(*a).error, "not_found");
  a->media(1, 0, false);
  CHECK(a->submit(request("storage.read")));
  CHECK_EQ(wait_reply(*a).result["text"].as_string(), "abc");
}

TEST("simulator: worker serializes, cancels during pause and resets failed writes") {
  std::unique_ptr<hg::SimFiles> w(hg::sim_files());
  CHECK(w);
  if (!w) return;
  hg::FileReply reply;
  w->pause(true);
  CHECK(w->submit(request("storage.write")));
  CHECK(!w->submit(request("storage.status")));
  std::this_thread::sleep_for(15ms);
  CHECK(!w->poll(reply));
  w->cancel();
  CHECK_EQ(wait_reply(*w).error, "cancelled");
  w->pause(false);
  w->media(1, 10, true);
  CHECK(w->submit(request("storage.write")));
  CHECK_EQ(wait_reply(*w).error, "io_error");
  w->media(1, 0, false);
  CHECK(w->submit(request("storage.write")));
  CHECK(wait_reply(*w).error.empty());
  CHECK(!w->poll(reply));
}

TEST("simulator: a delayed upload block cannot follow a card swap") {
  std::unique_ptr<hg::SimFiles> w(hg::sim_files());
  auto hash = [](const std::string& s) {
    auto d = hg::crypto::sha256(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    return hg::crypto::hex(d.data(), d.size());
  };
  auto args = hg::json::Value::object();
  args.set("path", "/probe").set("direction", "upload").set("card", "").set("overwrite", false)
      .set("job", std::string(32, 'a')).set("offset", "0").set("prefix", hash(""))
      .set("sha256", hash("a")).set("size", "1");
  CHECK(w->submit({hg::FileMode::Full, "@open", args, {}}));
  auto ready = wait_reply(*w);
  CHECK(ready.error.empty());
  CHECK(!ready.result["card"].as_string().empty());
  args.set("card", ready.result["card"]).set("limit", 1);
  w->pause(true);
  w->media(1, 30, false);
  CHECK(w->submit({hg::FileMode::Full, "@write", args, {'a'}}));
  w->media(2, 0, false);
  w->pause(false);
  CHECK_EQ(wait_reply(*w).error, "card_changed");
  auto list = request("storage.list");
  list.args.set("path", "/");
  CHECK(w->submit(std::move(list)));
  auto page = wait_reply(*w);
  CHECK(page.error.empty());
  CHECK_EQ(page.result["entries"].size(), 0u);
  w->media(1, 0, false);
  CHECK(w->submit({hg::FileMode::Full, "@write", args, {'a'}}));
  CHECK_EQ(wait_reply(*w).result["offset"].as_string(), "1");
  args.set("offset", "1");
  CHECK(w->submit({hg::FileMode::Full, "@finish", args, {}}));
  CHECK_EQ(wait_reply(*w).result["sha256"].as_string(), hash("a"));
}
