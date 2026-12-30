#pragma once
#include "hg/json.hpp"
#include "hg/crypto.hpp"
#include <atomic>
#include <string>
#include <vector>
#include <cstdint>

namespace hg {
enum class FileMode : uint8_t { Disabled, Sandbox, ReadOnly, Full };
struct FileVolume {
  virtual ~FileVolume() = default;
  virtual const char* root() const = 0;  // POSIX/VFS mount point, no trailing slash
  virtual void lock() = 0;
  virtual void unlock() = 0;
  virtual std::string identity() = 0;  // mounts on demand, empty on absence
  virtual json::Value capacity() = 0;  // fs, total, free, max_file
  virtual bool busy(const std::string& absolute) = 0;
  virtual std::string journal() = 0;
  virtual bool journal(const std::string& value) = 0;  // empty clears
};
struct FileRequest {
  FileMode mode = FileMode::Disabled;
  std::string name;
  json::Value args;
  std::vector<uint8_t> data;
};
struct FileReply {
  json::Value result = json::Value::object();
  std::string error;
  std::vector<uint8_t> data;
};
struct FileWorker {
  virtual ~FileWorker() = default;
  virtual bool submit(FileRequest&&) = 0;
  virtual bool poll(FileReply&) = 0;
  virtual void cancel() = 0;
  virtual void pause(bool) = 0;
  virtual bool needs_recovery() { return false; }
};
class Files {
 public:
  explicit Files(FileVolume& volume) : volume_(volume) {}
  FileReply run(const FileRequest& request);
  std::atomic<bool> cancelled{false}, paused{false};

 private:
  FileVolume& volume_;
  // Only the worker touches the current stream. Reopened streams re-hash the prefix.
  std::string job_, binding_;
  uint64_t offset_ = 0;
  crypto::Sha256 hash_;
};
}  // namespace hg
