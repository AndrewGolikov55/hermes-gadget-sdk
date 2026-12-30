#include "sim_files.hpp"
#include <chrono>
#include <condition_variable>
#include <cerrno>
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <mutex>
#include <sys/stat.h>
#include <thread>

namespace hg {
namespace {
namespace fs = std::filesystem;

class SimVolume final : public FileVolume {
  std::mutex mutex_;
  std::string base_, root_, journal_, id_;
  uint32_t card_ = 1;
  ino_t inode_ = 0;

 public:
  ~SimVolume() override {
    std::error_code ec;
    if (!base_.empty()) fs::remove_all(base_, ec);
  }
  void lock() override {
    mutex_.lock();
    if (!card_ || !id_.empty()) return;
    // Files reads root() before querying the card fingerprint.
    if (base_.empty()) {
      std::error_code ec;
      auto temp = fs::temp_directory_path(ec);
      if (ec || !temp.is_absolute()) return;
      auto name = (temp / "hgsim-XXXXXX").string();
      if (!mkdtemp(name.data())) return;
      base_ = std::move(name);
    }
    root_ = base_ + "/" + std::to_string(card_);
    struct stat st{};
    if (lstat(base_.c_str(), &st) || !S_ISDIR(st.st_mode)) return;
    if (mkdir(root_.c_str(), 0700) && errno != EEXIST) return;
    if (lstat(root_.c_str(), &st) || !S_ISDIR(st.st_mode)) return;
    inode_ = st.st_ino;
    auto fingerprint = root_ + ":" + std::to_string(inode_);
    auto digest = crypto::sha256(reinterpret_cast<const uint8_t*>(fingerprint.data()), fingerprint.size());
    id_ = crypto::hex(digest.data(), 16);
  }
  void unlock() override { mutex_.unlock(); }
  const char* root() const override { return root_.c_str(); }
  bool busy(const std::string&) override { return false; }
  std::string journal() override { return journal_; }
  bool journal(const std::string& value) override {
    if (value.size() > 4096) return false;
    journal_ = value;
    return true;
  }
  void select(uint32_t card) {
    std::lock_guard<std::mutex> guard(mutex_);
    card_ = card;
    id_.clear();
  }
  std::string identity() override {
    struct stat st{};
    if (id_.empty() || lstat(root_.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_ino != inode_) return {};
    return id_;
  }
  json::Value capacity() override {
    auto result = json::Value::object();
    std::error_code ec;
    auto space = fs::space(root_, ec);
    result.set("fs", "sim").set("max_file", nullptr).set("free", nullptr).set("total", nullptr);
    if (!ec) result.set("free", std::to_string(space.available)).set("total", std::to_string(space.capacity));
    return result;
  }
};

bool writes(const FileRequest& request) {
  const auto& name = request.name;
  return name == "storage.write" || name == "storage.append" || name == "storage.delete" ||
         name == "storage.copy" || name == "storage.move" || name == "storage.mkdir" ||
         name == "@write" || ((name == "@finish" || name == "@open") &&
                              request.args["direction"].as_string() == "upload");
}

class SimWorker final : public SimFiles {
  SimVolume volume_;
  Files files_{volume_};
  FileRequest request_;
  FileReply reply_;
  enum State { Idle, Pending, Running, Done, Stop };
  State state_ = Idle;
  std::mutex mutex_;
  std::condition_variable wake_;
  std::thread thread_;
  unsigned delay_ms_ = 0;
  bool fail_writes_ = false;

  void loop() {
    std::unique_lock<std::mutex> lock(mutex_);
    for (;;) {
      wake_.wait(lock, [&] { return state_ == Stop || state_ == Pending; });
      if (state_ == Stop) return;
      state_ = Running;
      const bool writing = writes(request_);
      if (writing && delay_ms_)
        wake_.wait_for(lock, std::chrono::milliseconds(delay_ms_), [&] { return files_.cancelled.load(); });
      wake_.wait(lock, [&] { return !files_.paused || files_.cancelled; });
      if (state_ == Stop) return;
      const bool fail = writing && fail_writes_;
      lock.unlock();
      if (files_.cancelled) reply_.error = "cancelled";
      else if (fail) reply_.error = "io_error";
      else reply_ = files_.run(request_);
      request_ = {};
      lock.lock();
      if (state_ == Stop) return;
      state_ = Done;
    }
  }

 public:
  ~SimWorker() override {
    {
      std::lock_guard<std::mutex> guard(mutex_);
      state_ = Stop;
      files_.cancelled = true;
      files_.paused = false;
    }
    wake_.notify_one();
    if (thread_.joinable()) thread_.join();
  }
  bool submit(FileRequest&& request) override {
    std::lock_guard<std::mutex> guard(mutex_);
    if (state_ != Idle) return false;
    if (!thread_.joinable()) thread_ = std::thread(&SimWorker::loop, this);
    files_.cancelled = false;
    request_ = std::move(request);
    state_ = Pending;
    wake_.notify_one();
    return true;
  }
  bool poll(FileReply& reply) override {
    std::lock_guard<std::mutex> guard(mutex_);
    if (state_ != Done) return false;
    reply = std::move(reply_);
    reply_ = {};
    state_ = Idle;
    return true;
  }
  void cancel() override {
    std::lock_guard<std::mutex> guard(mutex_);
    files_.cancelled = true;
    wake_.notify_one();
  }
  void pause(bool paused) override {
    std::lock_guard<std::mutex> guard(mutex_);
    files_.paused = paused;
    if (!paused) wake_.notify_one();
  }
  void media(uint32_t card, unsigned delay_ms, bool fail_writes) override {
    std::lock_guard<std::mutex> guard(mutex_);
    volume_.select(card);
    delay_ms_ = delay_ms;
    fail_writes_ = fail_writes;
  }
};
}  // namespace

SimFiles* sim_files() { return new SimWorker(); }
}  // namespace hg
