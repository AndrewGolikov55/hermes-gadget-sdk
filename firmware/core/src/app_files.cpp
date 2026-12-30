// Only App owns the transport. The volume worker never touches the connection.
#include "hg/app.hpp"
#if HG_FILES
#include "hg/protocol.hpp"

namespace hg {
namespace {
using json::Value;
struct FileAction {
  const char* name;
  bool writes;
  bool slow = false;
};
constexpr FileAction kFiles[] = {
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_BROWSE
    {"storage.status", false},
    {"storage.list", false},
    {"storage.stat", false},
    {"storage.read", false},
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_CHANGE
    {"storage.write", true},
    {"storage.append", true},
    {"storage.mkdir", true},
    {"storage.move", true},
    {"storage.delete", true},
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_COPY
    {"storage.copy", true, true},
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_FIND
    {"storage.find", false, true},
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_CHECKSUM
    {"storage.checksum", false, true},
#endif
    {nullptr, false}};
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_UPLOAD
constexpr bool kUpload = true;
#else
constexpr bool kUpload = false;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_DOWNLOAD
constexpr bool kDownload = true;
#else
constexpr bool kDownload = false;
#endif
bool writable(FileMode m) { return m == FileMode::Sandbox || m == FileMode::Full; }
bool hex_id(const std::string& s, size_t len) {
  return s.size() == len && s.find_first_not_of("0123456789abcdef") == std::string::npos;
}
bool decimal(const Value& value, uint64_t& out) {
  const auto& s = value.as_string();
  if (s.empty() || s.size() > 20 || (s[0] == '0' && s.size() > 1)) return false;
  uint64_t n = 0;
  for (unsigned char c : s) {
    if (c < '0' || c > '9' || n > (UINT64_MAX - (c - '0')) / 10) return false;
    n = n * 10 + (c - '0');
  }
  out = n;
  return true;
}
}  // namespace

void App::init_files() {
  files_.reset(new FileSession);
#if CONFIG_HG_FILES_FULL_DEFAULT
  const auto mode = setting("file_mode", "3");
#else
  const auto mode = setting("file_mode", "0");
#endif
  if (hal_.storage && mode.size() == 1 && mode[0] >= '0' && mode[0] <= '3')
    files_->mode = static_cast<FileMode>(mode[0] - '0');
  files_->recover = hal_.files->needs_recovery();
  files_->warning = files_->recover;
  files_->cancelled = setting("file_stop");
  files_->interrupted = setting("file_active");
  if (!hex_id(files_->interrupted, 32)) files_->interrupted.clear();
  if (writable(files_->mode) && hex_id(files_->cancelled, 32)) files_->cleanup = files_->cancelled;
  for (auto spec : kFiles) {
    if (!spec.name) break;
    Action action;
    action.name = spec.name;
    action.handler = [this, spec](const Value& args, Value& result, std::string& error) {
      auto& f = *files_;
      if (!online() || !paired_ || !f.negotiated || f.mode == FileMode::Disabled)
        error = "disabled";
      else if (spec.writes && !writable(f.mode))
        error = "read_only";
      else if (file_priority() || f.stage != FileSession::Idle || !f.job.empty() || !f.cleanup.empty())
        error = "busy";
      else if (!args.is_object() || f.id.as_string().empty())
        error = "invalid_args";
      else if (!hal_.files->submit({f.mode, spec.name, args, {}}))
        error = "busy";
      else {
        if (spec.slow || (std::string_view(spec.name) == "storage.delete" && args["recursive"].as_bool())) {
          f.job = f.id.as_string();
          f.stage = FileSession::Long;
          result.set("accepted", true).set("job", f.job);
        } else {
          f.stage = FileSession::Short;
          f.started = now();
        }
        return true;
      }
      return false;
    };
    add_action(std::move(action));
  }
}

void App::file_caps(Value& caps) {
  if (!files_ || files_->mode == FileMode::Disabled || hal_.transport->relayed()) return;
  auto names = Value::array();
  for (auto spec : kFiles) {
    if (spec.name && (!spec.writes || writable(files_->mode))) names.push(spec.name);
  }
  auto storage = Value::object();
  storage.set("v", 1)
      .set("actions", std::move(names))
      .set("block", 4096)
      .set("upload", kUpload && writable(files_->mode))
      .set("download", kDownload);
  if (!files_->interrupted.empty()) storage.set("pending", files_->interrupted);
  caps.set("storage", std::move(storage));
}

void App::file_welcome(const Value& caps) {
  if (!files_) return;
  const auto block = caps["block"].as_int();
  files_->negotiated = paired_ && !hal_.transport->relayed() && caps["v"].as_number() == 1 &&
                       files_->mode != FileMode::Disabled && block > 0 && block <= 4096 &&
                       caps["block"].as_number() == block;
  if (files_->negotiated) files_->block = static_cast<unsigned>(block);
}

void App::file_drop() {
  if (!files_) return;
  auto& f = *files_;
  f.negotiated = false;
  if (f.stage != FileSession::Idle && f.stage != FileSession::Cleanup) {
    hal_.files->cancel();
    f.stage = FileSession::Discard;
  }
  f.job.clear();
  f.stream = 0;
  f.offer = {};
  f.id = {};
}

void App::next_file_mode() {
  auto& f = *files_;
  unsigned next = (static_cast<unsigned>(f.mode) + 1) % 4;
  if (!hal_.storage || !hal_.storage->set("file_mode", std::to_string(next))) {
    check_result_ = "Save failed";
    return;
  }
  if (f.stream || !f.interrupted.empty()) file_cancel();
  if (f.stage == FileSession::Cleanup) {
    hal_.files->cancel();
    f.stage = FileSession::Discard;
  }
  file_drop();
  f.mode = static_cast<FileMode>(next);
  if (writable(f.mode) && !f.cancelled.empty()) f.cleanup = f.cancelled;
  f.recover = f.warning || !f.cleanup.empty();
  f.refresh = true;
}

void App::file_done(std::string error, const Value& result) {
  auto& f = *files_;
  if (!f.job.empty() && online() && paired_ && f.negotiated) {
    auto msg = proto::message("storage.done");
    msg.set("job", f.job).set("ok", error.empty()).set("result", result);
    if (!error.empty()) msg.set("error", error);
    send(msg);
  }
  if (!error.empty() && f.stream && f.upload) {
    f.cleanup = f.cancelled = f.job;
    if (hal_.storage) hal_.storage->set("file_stop", f.job);
  }
  if (f.interrupted == f.job && !f.job.empty()) {
    f.interrupted.clear();
    if (hal_.storage) hal_.storage->erase("file_active");
  }
  f.job.clear();
  f.stream = 0;
  f.offer = {};
  f.id = {};
  update_model();
}

void App::file_cancel() {
  auto& f = *files_;
  if (f.stage == FileSession::Long) {
    hal_.files->cancel();
    return;  // Poll once more for the actual count of deleted entries.
  }
  if (f.stage != FileSession::Idle) {
    hal_.files->cancel();
    f.stage = FileSession::Discard;
  }
  if (f.job.empty()) f.job = f.interrupted;
  if (f.stream || (!f.interrupted.empty() && f.job == f.interrupted)) {
    f.cleanup = f.cancelled = f.job;
    if (hal_.storage) hal_.storage->set("file_stop", f.job);
  }
  file_done("cancelled");
}

bool App::cancel_file(bool editing) {
  if (editing || settings_open() || !files_ || in_turn()) return false;
  if (!files_->stream && (files_->interrupted.empty() || !files_->job.empty())) return false;
  if (screen() != Screen::Ready && screen() != Screen::Offline && screen() != Screen::Connecting)
    return false;
  file_cancel();
  return true;
}

void App::file_control(const Value& msg) {
  if (!files_ || !online() || !paired_ || !files_->negotiated) return;
  auto& f = *files_;
  const auto& type = msg["type"].as_string();
  const auto& job = msg["job"].as_string();
  if (job.empty()) return;
  auto reject = [&](const char* error) {
    auto out = proto::message("storage.done");
    out.set("job", job).set("ok", false).set("error", error);
    send(out);
  };
  if (type == "storage.cancel") {
    if (job == f.job || (job == f.interrupted && f.job.empty()))
      file_cancel();
    else if (hex_id(job, 32) && f.job.empty()) {
      f.cleanup = f.cancelled = job;
      if (hal_.storage) hal_.storage->set("file_stop", job);
      reject("cancelled");
    }
    return;
  }
  const auto stream = msg["stream"].as_int();
  if (stream < 1 || stream > 255 || stream != msg["stream"].as_number() || !hex_id(job, 32))
    return reject("invalid_args");
  if (type == "storage.open") {
    if (job == f.cancelled) return reject("cancelled");
    if (!f.job.empty() || f.stage != FileSession::Idle || !f.cleanup.empty()) return reject("busy");
    const bool up = msg["direction"].as_string() == "upload";
    if (!up && msg["direction"].as_string() != "download") return reject("invalid_args");
    if ((up && !kUpload) || (!up && !kDownload)) return reject("unsupported");
    if (up && !writable(f.mode)) return reject("read_only");
    if (!decimal(msg["offset"], f.offset) || !hex_id(msg["prefix"].as_string(), 64) ||
        !msg["path"].is_string() || msg["path"].as_string().size() > 512 ||
        (up && (!decimal(msg["size"], f.size) || !hex_id(msg["sha256"].as_string(), 64) ||
                f.offset > f.size || !msg["overwrite"].is_bool())))
      return reject("invalid_args");
    // Publish the intent before creating an upload journal. An interrupted
    // handshake can then be reconciled even if ready never reached the hub.
    if (!f.interrupted.empty() && f.interrupted != job) return reject("busy");
    if (f.interrupted.empty()) {
      if (!hal_.storage || !hal_.storage->set("file_active", job)) return reject("io_error");
      f.interrupted = job;
    }
    if (!hal_.files->submit({f.mode, "@open", msg, {}})) {
      hal_.storage->erase("file_active");
      f.interrupted.clear();
      return reject("busy");
    }
    f.job = job;
    f.offer = msg;
    f.stage = FileSession::Open;
    f.upload = up;
    f.stream = static_cast<uint8_t>(stream);
    f.seq = 0;
    f.display_at = 0;
    if (!up) f.size = 0;
    update_model();
    return;
  }
  if (f.job != job || stream != f.stream || f.stage != FileSession::Idle) return;
  const bool finish = type == "storage.finish";
  uint64_t pos;
  if (finish) {
    if (f.offset != f.size || msg["sha256"].as_string() != f.offer["sha256"].as_string() ||
        !decimal(msg["size"], pos) || pos != f.size)
      return file_done("checksum_mismatch");
  } else if (type != "storage.ack" || f.upload || !decimal(msg["offset"], pos) || pos != f.offset ||
             pos >= f.size)
    return;
  auto args = f.offer;
  args.set("offset", std::to_string(f.offset)).set("limit", std::min<uint64_t>(f.block, f.size - f.offset));
  if (!hal_.files->submit({f.mode, finish ? "@finish" : "@read", std::move(args), {}}))
    return file_done("busy");
  f.stage = finish ? FileSession::Finish : FileSession::Read;
}

void App::file_binary(uint8_t stream, uint16_t seq, const uint8_t* bytes, size_t n) {
  if (!files_ || !online() || !paired_ || !files_->negotiated) return;
  auto& f = *files_;
  if (!stream || f.stream != stream || !f.upload || f.stage != FileSession::Idle || seq != f.seq) return;
  if (!n || n > f.block || n > f.size - f.offset) return file_done("invalid_size");
  auto args = f.offer;
  args.set("offset", std::to_string(f.offset)).set("limit", n);
  if (!hal_.files->submit({f.mode, "@write", std::move(args), {bytes, bytes + n}})) return file_done("busy");
  f.stage = FileSession::Write;
  ++f.seq;
}

std::string App::file_caption() const {
  const auto& f = *files_;
  const auto& path = f.offer["path"].as_string();
  auto name = path.substr(path.rfind('/') + 1);
  if (name.size() > 12) {
    size_t n = 12;
    while (n && (name[n] & 0xc0) == 0x80) --n;
    name = name.substr(0, n) + "..";
  }
  const auto percent = f.size ? static_cast<unsigned>(100.0 * f.offset / f.size) : 0u;
  return std::string(f.paused   ? "Pause "
                     : f.upload ? ">SD "
                                : "SD> ") +
         std::to_string(percent) + "% " + name;
}

bool App::file_priority() const {
  return mode_ == Mode::Listening || rec_on_ || in_stream_ >= 0 || speaking() || ota_busy() ||
         (box_ && (box_->recording || box_->stage == Delivery::Sending));
}

void App::file_tick() {
  auto& f = *files_;
  const bool priority = file_priority();
  if (f.stage == FileSession::Short && now() - f.started >= 15000) {
    hal_.files->cancel();
    f.stage = FileSession::Discard;
    auto msg = proto::message("action.result");
    msg.set("id", f.id).set("ok", false).set("error", "interrupted");
    if (online() && paired_ && f.negotiated) send(msg);
  }
  if (priority != f.paused) {
    hal_.files->pause(priority);
    f.paused = priority;
    if (f.stream) update_model();
  }
  if (priority) return;
  if (f.refresh && !settings_open() && !in_turn()) {
    f.refresh = false;
    tailnet_reconfigured();
    return;
  }
  if (f.stage == FileSession::Idle) {
    if (!f.cleanup.empty()) {
      if (writable(f.mode)) {
        auto args = Value::object();
        args.set("job", f.cleanup);
        if (!hal_.files->submit({f.mode, "@cancel", std::move(args), {}})) return;
        f.stage = FileSession::Cleanup;
      }
      f.cleanup.clear();
    } else if (f.recover && writable(f.mode) && f.job.empty()) {
      if (hal_.files->submit({f.mode, "@recover", Value::object(), {}})) {
        f.recover = false;
        f.stage = FileSession::Cleanup;
      }
    }
    return;
  }
  FileReply reply;
  if (!hal_.files->poll(reply)) return;
  const auto stage = f.stage;
  f.stage = FileSession::Idle;
  if (stage == FileSession::Discard) return;
  if (stage == FileSession::Cleanup) {
    f.warning = !reply.error.empty() || hal_.files->needs_recovery();
    return;
  }
  if (reply.result.has("recovery_pending")) {
    f.warning = reply.result["recovery_pending"].as_bool();
    f.recover = f.warning;
  }
  if (!online() || !paired_ || !f.negotiated) return file_drop();
  if (stage == FileSession::Short) {
    auto response = proto::message("action.result");
    response.set("id", f.id).set("ok", reply.error.empty());
    if (reply.error.empty())
      response.set("result", std::move(reply.result));
    else
      response.set("error", reply.error).set("result", std::move(reply.result));
    f.id = {};
    send(response);
    return;
  }
  if (!reply.error.empty() || stage == FileSession::Long || stage == FileSession::Finish ||
      (stage == FileSession::Open && reply.result["done"].as_bool()))
    return file_done(reply.error, reply.result);

  if (stage == FileSession::Open) {
    auto& r = reply.result;
    if (!decimal(r["size"], f.size) || !decimal(r["offset"], f.offset) || f.offset > f.size)
      return file_done("invalid_size");
    for (const auto* key : {"size", "sha256", "card", "offset"}) f.offer.set(key, r[key]);
    r.set("type", "storage.ready").set("job", f.job).set("stream", f.stream);
    if (!send(r)) return file_done("io_error");
  } else if (stage == FileSession::Write) {
    if (!decimal(reply.result["offset"], f.offset) || f.offset > f.size) return file_done("invalid_size");
    auto ack = proto::message("storage.ack");
    ack.set("job", f.job).set("stream", f.stream).set("offset", std::to_string(f.offset));
    if (!send(ack)) return file_done("io_error");
  } else if (stage == FileSession::Read) {
    if (reply.data.empty() || reply.data.size() > f.size - f.offset) return file_done("source_changed");
    f.offset += reply.data.size();
    reply.data.insert(reply.data.begin(), {5, f.stream, uint8_t(f.seq), uint8_t(f.seq >> 8)});
    ++f.seq;
    if (!hal_.transport->send_binary(reply.data.data(), reply.data.size())) return file_done("io_error");
  }
  if (!f.display_at || now() - f.display_at > 250) {
    f.display_at = now();
    update_model();
  }
}
}  // namespace hg
#endif
