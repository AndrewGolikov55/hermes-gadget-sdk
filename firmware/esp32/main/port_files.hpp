#pragma once
#include <cstdint>
#include <string>
#include <strings.h>

namespace hg { struct FileWorker; }
namespace hgp {
inline constexpr char kOutboxDir[] = "/outbox/HGOUTBOX";

// File operations close their handles before dropping the bus lock. The queue
// may keep a reader/writer and a directory scan open across calls.
struct CardUsers {
  static constexpr int max_files = 3;
  std::string file;
  bool scanning = false;
  bool open() const { return scanning || !file.empty(); }
  bool busy(const std::string& path) const {
    auto covers = [&](const char* open_path) {
      return strncasecmp(path.c_str(), open_path, path.size()) == 0 &&
             (!open_path[path.size()] || open_path[path.size()] == '/');
    };
    return (scanning && covers(kOutboxDir)) || (!file.empty() && covers(file.c_str()));
  }
};

struct CardGuard {
  CardGuard();
  ~CardGuard();
  CardGuard(const CardGuard&) = delete;
  CardGuard& operator=(const CardGuard&) = delete;
};

// The following calls require the guard. An outbox session stays bound to
// its original mount, even if the file worker sees a newly inserted card.
CardUsers& card_users();
bool mount_outbox();
uint32_t outbox_card();
bool release_outbox();
hg::FileWorker* card_files();
}  // namespace hgp
