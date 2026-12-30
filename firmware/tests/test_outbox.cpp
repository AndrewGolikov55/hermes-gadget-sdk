#include "check.hpp"
#include "hg/outbox.hpp"
#include "test_outbox_store.hpp"
using namespace hg;
namespace {
const Route route{"server", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"};
TEST("Outbox: each cut during draft promotion leaves one recoverable copy") {
  for (int cut = 0; cut < 15; ++cut) {
    TestOutboxStore sd;
    Outbox q(sd);
    CHECK(q.recover(route));
    CHECK(q.draft("hello"));
    sd.budget = cut;
    q.enqueue("hello");
    sd.reboot();
    Outbox after(sd);
    CHECK(after.recover(route));
    CHECK_EQ(after.count() + (after.saved_draft() == "hello"), 1u);
  }
}
TEST("Outbox: attempts survive resets and a receipt cannot revive as unsent") {
  for (int cut = 0; cut < 15; ++cut) {
    TestOutboxStore sd;
    Outbox q(sd);
    Claim c;
    CHECK(q.recover(route) && q.enqueue("one") && q.head(c) && q.mark_attempt(c));
    sd.budget = cut;
    q.retire(c);
    sd.reboot();
    Outbox after(sd);
    Claim found;
    CHECK(after.recover(route));
    CHECK(!after.count() || (after.head(found) && found.attempted && found.id == c.id));
  }
}
TEST("Outbox: wrong card, binding, truncated tail and full disk fail closed") {
  TestOutboxStore sd;
  Outbox q(sd);
  Claim c;
  CHECK(q.recover(route) && q.enqueue("мой текст") && q.head(c));
  sd.budget = 0;
  CHECK(!q.enqueue("fail"));
  sd.reboot();
  sd.card++;
  CHECK(!q.retire(c));
  sd.card--;
  Outbox other(sd);
  CHECK(!other.recover({"other", route.token}) || !other.head(c));
  sd.files.begin()->second.pop_back();
  CHECK(!q.recover(route) || !q.head(c));
  CHECK(!sd.files.empty());
}
TEST("Outbox: no partial voice, minute limit, authenticated replay and fixed buffers") {
  TestOutboxStore sd;
  Outbox q(sd);
  uint8_t data[1280]{1};
  CHECK(q.recover(route) && q.begin_voice() && q.append(data, sizeof data));
  sd.reboot();
  Outbox after(sd);
  CHECK(after.recover(route) && after.count() == 0 && after.begin_voice());
  for (int i=0; i<1500; ++i) CHECK(after.append(data, sizeof data));
  CHECK(after.finish());
  Claim c;
  CHECK(after.head(c) && c.size == 1920000 && c.voice);
  CHECK(after.read(c, 0, data, 1280) && data[0] == 1);
  after.stop_read();
  auto peak = sd.peak;
  for (int i=0; i<999; ++i) CHECK(after.enqueue("x"));
  CHECK_EQ(after.count(), 1000u);
  CHECK_EQ(sd.peak, peak);
}
}

TEST("Outbox: replacing a draft at power loss never revives stale text after retirement") {
  for (int cut=0;cut<15;++cut) {
    TestOutboxStore sd;
    Outbox before(sd);
    CHECK(before.recover(route) && before.draft("stale"));
    sd.budget=cut;
    before.draft("new");
    sd.reboot();
    Outbox recovered(sd);
    CHECK(recovered.recover(route));
    auto saved=recovered.saved_draft();
    CHECK(saved=="new" || saved=="stale");
    Claim c;
    CHECK(recovered.enqueue(saved) && recovered.head(c) && recovered.mark_attempt(c) && recovered.retire(c));
    sd.reboot();
    Outbox final_queue(sd);
    CHECK(final_queue.recover(route) && final_queue.saved_draft().empty());
  }
}
