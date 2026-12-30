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

TEST("Toggle: a torn tail after a minute recovers only verified samples and needs consent") {
  TestOutboxStore sd;
  Outbox q(sd);
  uint8_t data[1280]={9};
  CHECK(q.recover(route) && q.begin_voice(true));
  auto id=q.recording_id();
  for (int i=0;i<1502;++i) CHECK(q.append(data,sizeof data));
  CHECK_EQ(sd.syncs,12);
  sd.reboot();
  sd.files.begin()->second.pop_back();
  for (int boot=0;boot<2;++boot) {
    Outbox after(sd);
    CHECK(after.recover(route));
    CHECK(after.scanning());
    while (after.scanning()) CHECK(after.scan_step());
    CHECK_EQ(after.recovered_bytes(),1501u*1280);
    CHECK(!after.count() && !after.begin_voice(true));
    if (boot) CHECK(after.resolve(true));
    sd.reboot();
  }
  Outbox sent(sd);
  Claim c;
  CHECK(sent.recover(route) && sent.head(c) && c.toggle && c.id==id && c.size==1501u*1280);
  for (unsigned off=0;off<c.size;off+=1280) CHECK(sent.read(c,off,data,1280));
  CHECK(sent.mark_attempt(c) && sent.retire(c) && sd.files.empty());
}

TEST("Toggle: corrupt middle or swapped card cannot be approved or removed") {
  TestOutboxStore sd;
  Outbox q(sd);
  uint8_t data[1280]={3};
  CHECK(q.recover(route) && q.begin_voice(true) && q.append(data,1280) && q.append(data,1280));
  q.interrupt();
  sd.reboot();
  auto& raw=sd.files.begin()->second;
  raw[120]^=1;
  Outbox broken(sd);
  CHECK(broken.recover(route) && !broken.scan_step() && !broken.resolve(true));
  raw[120]^=1;
  sd.reboot();
  Outbox ok(sd);
  CHECK(ok.recover(route) && ok.scan_step());
  ++sd.card;
  CHECK(!ok.resolve(false) && !sd.files.empty());
  --sd.card;
  CHECK(ok.resolve(false) && sd.files.empty());
}

TEST("Toggle: first sync failure before a durable header keeps old queue usable") {
  TestOutboxStore sd;
  Outbox q(sd);
  CHECK(q.recover(route) && q.enqueue("first") && q.draft("draft"));
  sd.budget=1; // directory entry created, header write fails before the first sync
  CHECK(!q.begin_voice(true));
  sd.reboot();
  Outbox reset(sd);
  Claim head;
  CHECK(reset.recover(route) && reset.head(head) && reset.saved_draft()=="draft");
}

TEST("Toggle: two directory entries for an interrupted FAT rename are never modified") {
  TestOutboxStore sd;
  Outbox q(sd);
  uint8_t data[1280]={7};
  CHECK(q.recover(route) && q.begin_voice(true) && q.append(data,1280) && q.finish());
  auto first=sd.files.begin()->first;
  sd.files[first.substr(0,17)+"R"]=sd.files.at(first);
  auto before=sd.files;
  sd.reboot();
  Outbox boot(sd);
  CHECK(!boot.recover(route));
  CHECK(!boot.resolve(false) && sd.files==before);
}

TEST("Toggle: failed cancellation cannot be followed by a newer draft") {
  TestOutboxStore sd;
  Outbox q(sd);
  uint8_t data[1280]={7};
  CHECK(q.recover(route) && q.begin_voice(true) && q.append(data,1280));
  sd.budget=1;
  q.cancel();
  sd.budget=-1;
  CHECK(q.pending() && !q.draft("hide older recording"));
}
