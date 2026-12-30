#include "hg/app.hpp"
#if HG_CARD_OUTBOX
#include "hg/protocol.hpp"
#include <new>
#include <cstring>
#include <cstdlib>

namespace hg {
namespace {
bool reached(uint32_t now, uint32_t deadline) { return static_cast<int32_t>(now-deadline)>=0; }
json::Value envelope(const char* type, const Claim& c) {
  auto msg=proto::message(type);
  msg.set("outbox_v",1).set("id",c.id).set("route",c.route).set("size",c.size)
     .set("kind",c.voice?"pcm16":"text").set("sha256",c.digest);
  return msg;
}
}

std::string App::outbox_target() const {
  auto value=server_url_+"\n"+device_id_+"\n"+agent_profile_;
  auto hash=crypto::sha256(reinterpret_cast<const uint8_t*>(value.data()),value.size());
  return crypto::hex(hash.data(),16);
}

void App::init_outbox() {
  box_.reset(new(std::nothrow) Delivery);
  if (!box_ || !hal_.storage) return;
  const auto label=setting("ob_route");
  if (label.size()==64 && label.substr(0,32)==outbox_target()) {
    box_->route=label.substr(32);
    box_->target=label.substr(0,32);
    box_->enabled=setting("ob_enable")=="1";
  }
  box_->poll=now();
}

void App::welcome_outbox(const json::Value& msg) {
  auto& b=*box_;
  b.offered.clear();
  auto route=msg["route"].str_or("");
  if (!paired_ || msg["outbox_v"].as_int()!=1 || route.size()!=32 ||
      route.find_first_not_of("0123456789abcdef")!=std::string::npos) return;
  b.offered=route;
  if (b.route.empty()) {
    b.route=route;
    b.target=outbox_target();
    if (!hal_.storage->set("ob_route",b.target+b.route)) { b.route.clear(); return; }
  }
  if (b.route!=route || b.target!=outbox_target()) { b.reason=tr(i18n::Msg::ObRoute); return; }
  b.poll=now();
  if (setting("ob_enable").empty() && hal_.outbox->mount()) {
    b.offer=true;
    hal_.storage->set("ob_enable","0");
    set_hint_flash(tr(i18n::Msg::ObOffer));
  }
}

bool App::enable_outbox(bool enabled) {
  if (!box_ || box_->recording || !hal_.storage) return false;
  auto& b=*box_;
  if (enabled && (b.route.empty() || b.target!=outbox_target() || (online() && b.route!=b.offered)))
    return false;
  if (enabled && !b.enabled) {
    if (!hal_.outbox->mount()) return false;
    auto card=hal_.outbox->identity();
    if (!card || !hal_.storage->set("ob_card",std::to_string(card))) return false;
    if (!hal_.storage->get("ob_sent") && !hal_.storage->set("ob_sent","0")) return false;
  }
  if (!hal_.storage->set("ob_enable",enabled?"1":"0")) return false;
  b.offer=false;
  b.enabled=enabled;
  if (!enabled) {
    pause_upload();
    b.files.reset(); hal_.outbox->unmount(); b.stage=Delivery::Ready; b.reason.clear();
    b.retry=b.delayed_ack=b.confirm=false;
    return true;
  }
  b.poll=now();
  pump_outbox(now());
  return outbox_enabled();
}

bool App::outbox_enabled() const {
  return box_ && box_->enabled && box_->files && !interpret_ && box_->target==outbox_target();
}
uint32_t App::outbox_count() const { return box_ && box_->files ? box_->files->count() : 0; }
bool App::outbox_blocked() const { return box_ && box_->stage==Delivery::Blocked; }
bool App::route_ok() const {
  return online() && paired_ && box_ && box_->offered==box_->route && !profile_switch_pending()
      && outbox_enabled();
}

void App::reset_delivery() {
  auto& b=*box_;
  b.live=false; b.offered.clear(); b.retry=false; b.delayed_ack=false;
  if (b.files) b.files->stop_read();
  if (b.stage!=Delivery::Blocked) b.stage=Delivery::Ready;
}

void App::storage_error() {
  auto& b=*box_;
  b.failed=true; b.live=false; b.reason=tr(i18n::Msg::ObFailed);
  if (!b.recording) {
    b.files.reset(); hal_.outbox->unmount(); b.poll=now()+3000;
    b.stage=Delivery::Ready; b.retry=false; b.delayed_ack=false;
  }
  set_hint_flash(b.reason);
}

void App::pause_upload() {
  if (box_->stage==Delivery::Sending) {
    box_->files->stop_read();
    if (online()) send(proto::message("audio.cancel"));
    box_->stage=Delivery::Ready;
  }
}

void App::bind_editor() {
  if (outbox_enabled()) box_->edit_id=box_->files->draft_id();
}

bool App::editor_matches() const {
  return outbox_enabled() && (!box_->edit_id || *box_->edit_id==box_->files->draft_id());
}

bool App::save_draft(std::string_view text) {
  if (!editor_matches() || box_->recording) return false;
  pause_upload();
  if (box_->files->draft(text)) { bind_editor(); return true; }
  storage_error(); return false;
}
std::string App::saved_draft() const { return outbox_enabled()?box_->files->saved_draft():std::string{}; }
bool App::queue_text(std::string_view text, bool promote) {
  if (!outbox_enabled() || box_->recording || text.empty() || (promote && !editor_matches())) return false;
  auto i=text.find_first_not_of(" \t\r\n");
  if (i==text.npos) return false;
  if (text[i]=='/') {
    if (!online() || !paired_) { if (promote) save_draft(text); set_hint_flash(tr(i18n::Msg::ObCommand)); return false; }
    if (promote && !save_draft("")) return false;
    submit_text(text);
    return true;
  }
  pause_upload();
  if (!box_->files->enqueue(text,promote)) { storage_error(); return false; }
  if (promote) box_->edit_id.reset();
  set_hint_flash(tr(i18n::Msg::ObSaved)); update_model(); return true;
}

void App::defer_delivery(bool retry) {
  auto& b=*box_;
  b.stage=Delivery::Pause; b.due=now()+b.delay; b.retry=retry;
  b.delay=std::min<uint32_t>(30000,2*b.delay);
}

void App::retry_outbox() {
  if (outbox_blocked()) { box_->stage=Delivery::Ready; box_->reason.clear(); box_->confirm=false; }
}
bool App::discard_head() {
  if (!outbox_blocked() || !box_->files || box_->recording) return false;
  if (!box_->confirm) { box_->confirm=true; return false; }
  if (!box_->files->retire(box_->item)) { storage_error(); return false; }
  retry_outbox(); return true;
}

void App::h_outbox_receipt(const json::Value& m) {
  if (!box_ || !route_ok()) return;
  auto& b=*box_;
  auto& c=b.item;
  if ((b.stage!=Delivery::Waiting && b.stage!=Delivery::Pause) ||
      m["outbox_v"].as_int()!=1 || m["id"].as_string()!=c.id || m["route"].as_string()!=c.route ||
      m["size"].as_int()!=c.size || m["sha256"].as_string()!=c.digest ||
      m["kind"].as_string()!=(c.voice?"pcm16":"text")) return;
  auto v=m["verdict"].as_string();
  if (v=="accepted") {
    if (b.recording) { b.delayed_ack=true; return; }
    if (!b.files->retire(c)) { storage_error(); return; }
    b.stage=Delivery::Ready; b.retry=false; b.delay=1000; b.reason.clear();
    set_hint_flash(tr(i18n::Msg::ObAccepted));
  } else if (v=="retry") defer_delivery(true);
  else {
    b.stage=Delivery::Blocked; b.confirm=false; b.retry=false;
    b.reason=v=="blocked"?tr(i18n::Msg::ObDenied):v=="conflict"?tr(i18n::Msg::ObConflict):tr(i18n::Msg::ObHold);
    set_hint_flash(b.reason);
  }
}

void App::send_committed() {
  auto& b=*box_;
  auto& c=b.item;
  auto msg=envelope(c.voice?"audio.end":"text",c);
  if (c.voice) msg.set("stream",b.stream).set("frames",b.frame);
  else {
    std::string text(c.size,'\0');
    if (!b.files->read(c,0,reinterpret_cast<uint8_t*>(text.data()),c.size)) { storage_error(); return; }
    msg.set("text",text);
  }
  if (!b.files->mark_attempt(c)) { storage_error(); return; }
  // Durable anti-rollback boundary outside the removable volume. If power
  // fails before send, a lookup can be inconclusive but cannot repeat work.
  if (b.files->sequence()>b.watermark) {
    b.watermark=b.files->sequence();
    if (!hal_.storage->set("ob_sent",std::to_string(b.watermark))) { storage_error(); return; }
  }
  c.attempted=true;
  b.stage=Delivery::Waiting; b.due=now()+10000;
  if (!send(msg)) defer_delivery(true); // transport refused before enqueue
}

void App::pump_outbox(uint32_t t) {
  auto& b=*box_;
  if (!b.enabled || b.recording || recording_unsent()) return;
  if (reached(t,b.poll)) {
    b.poll=t+3000;
    if (!b.files) {
      auto mark=setting("ob_sent");
      if (mark.empty() || mark.find_first_not_of("0123456789")!=mark.npos ||
          !hal_.outbox->mount() || setting("ob_card")!=std::to_string(hal_.outbox->identity()) ||
          !hal_.outbox->unlock(true)) { storage_error(); return; }
      b.watermark=std::strtoull(mark.c_str(),nullptr,10);
      b.files.reset(new(std::nothrow) Outbox(*hal_.outbox));
      if (!b.files || !b.files->recover({b.target,b.route},b.watermark)) { storage_error(); return; }
      b.failed=false; b.reason.clear();
    } else if (!b.files->ready()) { storage_error(); return; }
  }
  if (!route_ok() || !outbox_count() || b.stage==Delivery::Blocked) return;
  if (b.delayed_ack) {
    b.delayed_ack=false;
    if (!b.files->retire(b.item)) { storage_error(); return; }
    b.stage=Delivery::Ready; b.delay=1000; set_hint_flash(tr(i18n::Msg::ObAccepted)); return;
  }
  if (b.stage==Delivery::Waiting) {
    if (reached(t,b.due)) defer_delivery(false);
    return;
  }
  if (b.stage==Delivery::Pause && !reached(t,b.due)) return;
  auto& c=b.item;
  if (b.stage!=Delivery::Sending) {
    if (!b.files->head(c)) { storage_error(); return; }
    if ((c.attempted || b.files->sequence()<=b.watermark) && !b.retry) {
      b.stage=Delivery::Waiting; b.due=t+10000;
      if (!send(envelope("outbox.status",c))) defer_delivery(false);
      return;
    }
    b.retry=false;
    if (!c.voice) { send_committed(); return; }
    b.stream=mic_stream_=static_cast<uint8_t>(mic_stream_%250+1);
    b.offset=0; b.frame=0;
    auto msg=proto::message("audio.start");
    msg.set("outbox_v",1).set("id",c.id).set("route",c.route).set("stream",b.stream)
       .set("rate",16000).set("format","pcm16").set("resent",1);
    if (!send(msg)) { defer_delivery(true); return; }
    b.stage=Delivery::Sending; b.due=t+10000;
    return;
  }
  auto n=std::min<uint32_t>(Outbox::kBlock,c.size-b.offset);
  frame_buf_.resize(proto::kBinaryHeader+n);
  proto::write_binary_header(frame_buf_.data(),proto::Channel::Audio,b.stream,b.frame);
  if (!b.files->read(c,b.offset,frame_buf_.data()+proto::kBinaryHeader,n)) {
    send(proto::message("audio.cancel")); storage_error(); return;
  }
  if (!hal_.transport->send_binary(frame_buf_.data(),frame_buf_.size())) {
    pause_upload(); defer_delivery(true); return;
  }
  b.offset+=n; ++b.frame;
  if (b.offset==c.size) send_committed();
}
}  // namespace hg
#endif
