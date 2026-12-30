#include "hg/files.hpp"
#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#endif
#if !defined(_WIN32) && (!defined(ESP_PLATFORM) || CONFIG_HG_FILES)
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <strings.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace hg {
namespace {
using S = std::string;
using V = std::string_view;
using J = json::Value;
using Hash = crypto::Sha256;
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_BROWSE
constexpr bool kBrowse = true;
#else
constexpr bool kBrowse = false;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_CHANGE
constexpr bool kChange = true;
#else
constexpr bool kChange = false;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_FIND
constexpr bool kFind = true;
#else
constexpr bool kFind = false;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_COPY
constexpr bool kCopy = true;
#else
constexpr bool kCopy = false;
#endif
#if !defined(ESP_PLATFORM) || CONFIG_HG_FILES_CHECKSUM
constexpr bool kChecksum = true;
#else
constexpr bool kChecksum = false;
#endif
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
constexpr size_t block = 4096;
constexpr auto invalid = "invalid_path";
constexpr auto bad = "invalid_args";
constexpr auto changed = "source_changed";

S digest(Hash h) {
  auto d = h.finish();
  return crypto::hex(d.data(), d.size());
}
S sha(V text) {
  Hash h;
  h.update(text);
  return digest(h);
}
bool hex(V s, size_t n) { return s.size() == n && s.find_first_not_of("0123456789abcdef") == V::npos; }
bool number(V s, uint64_t& n) {
  n = 0;
  if (s.empty() || (s.size() > 1 && s[0] == '0')) return false;
  for (char c : s) {
    if (c < '0' || c > '9' || n > (UINT64_MAX - (c - '0')) / 10) return false;
    n = n * 10 + (c - '0');
  }
  return true;
}
bool count(const J& v, uint64_t& n) {
  if (v.is_string()) return number(v.as_string(), n);
  if (!v.is_number() || !(v.as_number() >= 0 && v.as_number() <= 9007199254740991.)) return false;
  n = static_cast<uint64_t>(v.as_number());
  return static_cast<double>(n) == v.as_number();
}
bool integer(const J& v, int min, int max) {
  return v.is_number() && v.as_number() >= min && v.as_number() <= max && v.as_int() == v.as_number();
}

// Return the last complete UTF-8 boundary. A partial final scalar is only
// allowed for a short text read, never for names or at the end of a file.
bool utf8(V s, size_t& end, bool more = false) {
  end = 0;
  while (end < s.size()) {
    unsigned char c = s[end];
    if (!c || c >= 0xf5 || (c >= 0x80 && c < 0xc2)) return false;
    size_t n = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
    if (end + n > s.size()) return more && end;
    for (size_t k = 1; k < n; ++k)
      if ((s[end + k] & 0xc0) != 0x80) return false;
    if (n >= 3) {
      unsigned char b = s[end + 1];
      if ((c == 0xe0 && b < 0xa0) || (c == 0xed && b >= 0xa0) || (c == 0xf0 && b < 0x90) ||
          (c == 0xf4 && b >= 0x90))
        return false;
    }
    end += n;
  }
  return true;
}
bool component(V s) {
  size_t end;
  if (s.empty() || s.size() > 255 || s.back() == '.' || s.back() == ' ' ||
      s.find_first_of("\\:\"<>|?*/") != V::npos || !utf8(s, end))
    return false;
  for (unsigned char c : s)
    if (c < 32 || c == 127) return false;
  // A FAT short name must never select an object via its generated alias.
  size_t t = s.rfind('~');
  return t == V::npos || t + 1 == s.size() || s[t + 1] < '0' || s[t + 1] > '9';
}
bool valid(V path) {
  if (path == "/") return true;
  if (path.empty() || path.front() != '/' || path.size() > 512) return false;
  while (!path.empty()) {
    path.remove_prefix(1);
    size_t n = path.find('/');
    if (!component(path.substr(0, n))) return false;
    if (n == V::npos) break;
    path.remove_prefix(n);
  }
  return true;
}
S join(const S& dir, const S& name) { return dir == "/" ? "/" + name : dir + "/" + name; }
S parent(const S& p) { return p.substr(0, std::max<size_t>(1, p.rfind('/'))); }
bool match(V pat, V name) {
  size_t i = 0, j = 0, star = V::npos, retry = 0;
  auto next = [](V s, size_t p) {
    do {
      ++p;
    } while (p < s.size() && (s[p] & 0xc0) == 0x80);
    return p;
  };
  while (j < name.size()) {
    if (i < pat.size() && pat[i] == '*') {
      star = ++i;
      retry = j;
    } else if (i < pat.size() && pat[i] == '?') {
      ++i;
      j = next(name, j);
    } else if (i < pat.size() && pat[i] == name[j]) {
      ++i;
      ++j;
    } else if (star != V::npos) {
      i = star;
      j = retry = next(name, retry);
    } else
      return false;
  }
  while (i < pat.size() && pat[i] == '*') ++i;
  return i == pat.size();
}

// Pin the parent directory on hosts. FAT has no links, and VFS calls
// run under the same volume lock as every other user of the card.
struct Entry {
#ifdef ESP_PLATFORM
  const char* path;
  explicit Entry(const S& p) : path(p.c_str()) {}
  int info(struct stat& s) { return ::stat(path, &s); }
  int open(int f) { return ::open(path, f, 0600); }
  int make() { return ::mkdir(path, 0700); }
  int erase(bool dir) { return dir ? ::rmdir(path) : ::unlink(path); }
  int move(Entry& to) { return ::rename(path, to.path); }
  DIR* list() { return ::opendir(path); }
#else
  int fd;
  const char* leaf;
  explicit Entry(const S& p) : fd(::open("/", O_RDONLY | O_DIRECTORY)), leaf(p.c_str() + 1) {
    while (fd >= 0) {
      const char* slash = strchr(leaf, '/');
      if (!slash) break;
      int next = openat(fd, S(leaf, slash).c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
      int err = errno;
      ::close(fd);
      fd = next;
      errno = err;
      leaf = slash + 1;
    }
  }
  ~Entry() {
    if (fd >= 0) ::close(fd);
  }
  int info(struct stat& s) { return fd < 0 ? -1 : fstatat(fd, leaf, &s, AT_SYMLINK_NOFOLLOW); }
  int open(int f) { return fd < 0 ? -1 : openat(fd, leaf, f | O_NOFOLLOW, 0600); }
  int make() { return fd < 0 ? -1 : mkdirat(fd, leaf, 0700); }
  int erase(bool dir) { return fd < 0 ? -1 : unlinkat(fd, leaf, dir ? AT_REMOVEDIR : 0); }
  int move(Entry& to) {
    if (fd < 0 || to.fd < 0) return -1;
#ifdef __APPLE__
    return renameatx_np(fd, leaf, to.fd, to.leaf, RENAME_EXCL);
#elif defined(__linux__) && defined(RENAME_NOREPLACE)
    return renameat2(fd, leaf, to.fd, to.leaf, RENAME_NOREPLACE);
#else
    return renameat(fd, leaf, to.fd, to.leaf);
#endif
  }
  DIR* list() {
    int d = open(O_RDONLY | O_DIRECTORY);
    if (d < 0) return nullptr;
    DIR* dir = fdopendir(d);
    if (!dir) ::close(d);
    return dir;
  }
#endif
};

struct Info {
  bool exists = false, dir = false;
  uint64_t size = 0;
  time_t time = 0;
  J json() const {
    J v;
    v.set("type", dir ? "directory" : "file").set("size", dir ? J() : J(std::to_string(size)));
    return v;
  }
};

struct Operation {
  FileVolume& vol;
  Files& worker;
  const FileRequest& req;
  FileReply& reply;
  const J& a;
  J& out;
  S card, root;
  size_t mountLength;
  bool sandbox, writable;

  Operation(FileVolume& v, Files& w, const FileRequest& r, FileReply& f)
      : vol(v),
        worker(w),
        req(r),
        reply(f),
        a(r.args),
        out(f.result),
        sandbox(r.mode == FileMode::Sandbox),
        writable(sandbox || r.mode == FileMode::Full) {
    vol.lock();
    root = vol.root();
#ifndef ESP_PLATFORM
    // The mount itself is supplied by the driver. Resolve host aliases like
    // /tmp -> /private/tmp before the no-follow walk within the volume.
    if (!root.empty()) {
      const auto slash = root.rfind('/');
      if (slash != S::npos && slash != 0) {
        if (char* real = realpath(root.substr(0, slash).c_str(), nullptr)) {
          root = real + root.substr(slash);
          free(real);
        }
      }
    }
#endif
    mountLength = root.size();
    if (sandbox) root += "/Hermes";
  }
  ~Operation() { vol.unlock(); }
  bool fail(const char* e) {
    reply.error = e;
    return false;
  }
  bool io() {
    return fail(errno == ENOSPC                         ? "no_space"
                : errno == EEXIST || errno == ENOTEMPTY ? "exists"
                : errno == ENOENT                       ? "not_found"
                : errno == ELOOP || errno == ENOTDIR    ? invalid
                                                        : "io_error");
  }
  bool live() {
    if (worker.cancelled) return fail("cancelled");
    return vol.identity() == card || fail("card_changed");
  }
  bool yield() {
    vol.unlock();
    while (worker.paused && !worker.cancelled) usleep(10000);
    vol.lock();
    return live();
  }
  S physical(const S& p) const { return p == "/" ? root : root + p; }
  bool fits(const S& p) {
#ifdef ESP_PLATFORM
    if (p.size() + (sandbox ? 7 : 0) >= FILENAME_MAX) return fail(invalid);
#endif
    return valid(p) || fail(invalid);
  }
  bool inspect(const S& p, Info& info, bool missing = false, bool parents = false, bool listed = false) {
    if (!fits(p)) return false;
    info = {};
    if (!sandbox && p == "/") {
      if (vol.busy(vol.root())) return fail("busy");
      info.exists = info.dir = true;
      return true;
    }
    S abs = physical(p);
    // listed is used only for a child just returned by readdir while
    // its validated parent remains under the same volume lock.
    size_t pos = listed ? abs.rfind('/') : mountLength;
    while (pos < abs.size()) {
      size_t end = abs.find('/', pos + 1);
      bool last = end == S::npos;
      S sub = abs.substr(0, end);
      struct stat st{};
      if (Entry(sub).info(st)) {
        if (errno == ENOENT && last && missing) return true;
        if (errno != ENOENT || last || !parents) return io();
        if (Entry(sub).make()) return io();
      } else {
        if (!S_ISDIR(st.st_mode) && (!last || !S_ISREG(st.st_mode))) return fail(invalid);
#ifndef ESP_PLATFORM
        if (S_ISREG(st.st_mode) && st.st_nlink != 1) return fail(invalid);
#else
        // A valid-looking SFN (even one without '~') is not sufficient.
        // Require a matching long directory entry for each existing component.
        if (!listed) {
          DIR* d = Entry(abs.substr(0, pos)).list();
          if (!d) return io();
          bool found = false;
          while (auto* ent = readdir(d)) {
            if (!strcasecmp(sub.c_str() + pos + 1, ent->d_name)) {
              found = true;
              break;
            }
          }
          closedir(d);
          if (!found) return fail(invalid);
        }
#endif
        if (last) {
          info = {true, bool(S_ISDIR(st.st_mode)), uint64_t(st.st_size), st.st_mtime};
          if (vol.busy(S(vol.root()) + abs.substr(mountLength))) return fail("busy");
        }
      }
      pos = end;
    }
    return true;
  }
  bool file(const S& p, Info& info, bool missing = false) {
    return inspect(p, info, missing) && (!info.dir || fail(invalid));
  }
  bool room(uint64_t size, uint64_t extra) {
    J cap = vol.capacity();
    uint64_t n;
    if (size > INT64_MAX || (count(cap["max_file"], n) && size > n)) return fail("too_large");
    return !count(cap["free"], n) || n >= extra || fail("no_space");
  }
  bool read(const S& p, uint64_t off, uint8_t* buf, size_t len) {
    int fd = Entry(physical(p)).open(O_RDONLY);
    if (fd < 0) return io();
    bool ok = (!off || lseek(fd, off, SEEK_SET) == off_t(off)) && ::read(fd, buf, len) == ssize_t(len);
    if (close(fd) || !ok) return fail("io_error");
    return true;
  }
  bool write(const S& p, uint64_t off, const uint8_t* buf, size_t len, bool create, bool append = false) {
    int fd = Entry(physical(p)).open(O_WRONLY | (create ? O_CREAT | O_EXCL : 0));
    if (fd < 0) return io();
    ssize_t n = -1;
    if ((!off || lseek(fd, off, SEEK_SET) == off_t(off))) n = len ? ::write(fd, buf, len) : 0;
    if (append) out.set("written", std::to_string(n < 0 ? 0 : n));
    bool ok = n == ssize_t(len) && fsync(fd) == 0;
    int err = errno;
    if (close(fd) || !ok) return fail(err == ENOSPC ? "no_space" : "io_error");
    return true;
  }
  // Bound memory, close all descriptors before surrendering the bus and
  // validate both paths again when the outbox yields it back.
  bool scan(const S& p, uint64_t length, Hash& h, const S& copy = "") {
    std::vector<uint8_t> buf(std::min<uint64_t>(block, length));
    for (uint64_t off = 0; off < length;) {
      if (off && !yield()) return false;
      Info src, dst;
      size_t n = std::min<uint64_t>(block, length - off);
      if (!file(p, src) || src.size < length || (!copy.empty() && src.size != length) ||
          !read(p, off, buf.data(), n)) {
        if (reply.error.empty()) fail(changed);
        return false;
      }
      if (kCopy && !copy.empty()) {
        if (!file(copy, dst)) return false;
        if (dst.size != off) return fail(changed);
        if (!write(copy, off, buf.data(), n, false)) return false;
      }
      h.update(buf.data(), n);
      off += n;
    }
    return true;
  }
  bool fingerprint(const S& p, S& sum) {
    Info src;
    if (!file(p, src, true)) return false;
    sum.clear();
    if (!src.exists) return true;
    Hash h;
    if (!scan(p, src.size, h)) return false;
    sum = digest(h);
    return true;
  }
  bool verify(const S& p, const S& expected) {
    S actual;
    return fingerprint(p, actual) && (actual == expected || fail(changed));
  }
  bool rename(const S& from, const S& to) {
    Info src, dst;
    if (!live() || !inspect(from, src) || !inspect(to, dst, true)) return false;
    if (dst.exists) return fail("exists");
    S target = physical(to);
    Entry end(target);
    return !Entry(physical(from)).move(end) || io();
  }
  bool remove(const S& p, bool dir) {
    Info st;
    if (!live() || !inspect(p, st)) return false;
    if (st.dir != dir) return fail(changed);
    return !Entry(physical(p)).erase(dir) || io();
  }

  // Iterative traversal keeps only one DIR open. Resume a parent by
  // position after descent. Deletion restarts that directory after each cut.
  bool walk(S dir, bool find, bool deleting) {
    const S& pattern = a["pattern"].as_string();
    const int depth = find ? a["depth"].as_int(16) : 0;
    const size_t limit = a["limit"].as_int(32);
    S cursor = a["cursor"].as_string();
    uint64_t skip = 0, seen = 0, removed = 0;
    size_t sep = cursor.find('.');
    if (a.has("cursor") && (sep == S::npos || !number(cursor.substr(0, sep), skip)))
      return fail("invalid_cursor");
    Hash h;
    h.update(card);
    h.update(std::to_string(int(req.mode)) + req.name + dir + "\n" + pattern + "\n" + std::to_string(depth));
    J entries = J::array();
    size_t budget = 4096;
    bool more = false;
    std::vector<long> stack;
    long position = 0;
    std::vector<S> batch;
    size_t at = 0;
    if (deleting) out.set("deleted", 0);
    for (;;) {
      if (at == batch.size()) {
        batch.clear();
        at = 0;
        Info info;
        if (!inspect(dir, info)) return false;
        DIR* d = Entry(physical(dir)).list();
        if (!d) return io();
        // telldir cookies are invalid after closedir on macOS.
        errno = 0;
        for (long i = 0; i < position; ++i)
          if (!readdir(d)) break;
        size_t bytes = 0;
        while (bytes < 1024 && batch.size() < 32) {
          auto ent = readdir(d);
          if (!ent) break;
          batch.emplace_back(ent->d_name);
          bytes += batch.back().size();
        }
        int err = errno;
        if (closedir(d) || err) return fail("io_error");
      }
      if (batch.empty()) {
        if (kChange && deleting) {
          if (!remove(dir, true)) return false;
          out.set("deleted", ++removed);
        }
        if (stack.empty()) break;
        dir = parent(dir);
        position = stack.back();
        stack.pop_back();
      } else {
        const auto& name = batch[at++];
        ++position;
        if (name == "." || name == "..") continue;
        S p = join(dir, name);
        Info child;
        if (!inspect(p, child, false, false, true)) return false;
        if (kChange && deleting && !child.dir) {
          if (!remove(p, false)) return false;
          position = 0;
          out.set("deleted", ++removed);
        }
        if (!deleting) {
          h.update(p + "\n" + std::to_string(child.size) + "\n" + std::to_string(child.time) +
                   (child.dir ? "d" : "f"));
          if ((!kFind || !find || match(pattern, name)) && ++seen > skip && !more) {
            J v = child.json();
            v.set("name", name);
            if (find) v.set("path", p);
            size_t bytes = v.dump().size() + 1;
            more = entries.size() >= limit || bytes > budget;
            if (!more) {
              entries.push(std::move(v));
              budget -= bytes;
            }
          }
        }
        if (child.dir && (deleting || int(stack.size()) < depth)) {
          stack.push_back(deleting ? 0 : position);
          dir = std::move(p);
          at = batch.size();
          position = 0;
        }
      }
      if (at == batch.size() || worker.cancelled || worker.paused) {
        at = batch.size();
        if (!yield()) return false;
      }
    }
    if (deleting) return true;
    S token = digest(h);
    if (!cursor.empty() &&
        (skip == 0 || skip >= seen || cursor.substr(sep + 1) != sha(token + std::to_string(skip))))
      return fail("invalid_cursor");
    S next = std::to_string(skip + entries.size());
    out.set("cursor", more ? J(next + "." + sha(token + next)) : J());
    out.set("entries", std::move(entries));
    return true;
  }

  // The journal lives off-card. Only verified contents at the expected
  // path may be moved back or removed. A conflict leaves the journal intact.
  J log;
  bool save(const S& stage) {
    const auto previous = log["stage"];
    log.set("stage", stage);
    if (vol.journal(log.dump())) return true;
    log.set("stage", previous);
    return fail("io_error");
  }
  bool sameCard() {
    return (log["card"].as_string() == card && log["mode"].as_int() == int(req.mode)) || fail("card_changed");
  }
  S temp(const char* ext) const {
    return "/HG" + sha(log["path"].as_string() + log["job"].as_string()).substr(0, 24) + ext;
  }
  bool cleanup(const S& p, const S& sum) {
    S found;
    if (!fingerprint(p, found)) return false;
    if (found.empty()) return true;
    if (found != sum) return fail(changed);
    return remove(p, false);
  }
  bool cleanupCancelled() {
    if (!cleanup(temp(".tmp"), log["partial"].as_string())) {
      // A reboot can lose the in-memory hash. Retain the unverified file,
      // but don't lock every unrelated write behind this abandoned job.
      if (reply.error == changed) {
        log.set("partial", nullptr).set("retained", true);
        save("cancelled");
      }
      return false;
    }
    log.set("partial", nullptr);
    return save("cancelled");
  }
  bool recover() {
    if (log["stage"].as_string() == "copying") {
      if (!writable || !sameCard()) return fail("card_changed");
      log.set("partial", log["sha256"]);
      if (!save("cancelled")) return false;
    }
    if (log["stage"].as_string() == "cancelled" && log["partial"].is_string()) {
      if (!writable) return fail("read_only");
      return sameCard() && cleanupCancelled();
    }
    if (log["stage"].as_string() != "publish") return true;
    if (!writable) return fail("read_only");
    if (!sameCard()) return false;
    const S dst = log["path"].as_string(), bak = temp(".bak");
    const S old = log["old"].as_string(), sum = log["sha256"].as_string();
    S now, backup;
    if (!hex(sum, 64) || (!old.empty() && !hex(old, 64))) return fail("io_error");
    if (!fingerprint(dst, now) || !fingerprint(bak, backup)) return false;
    if (!backup.empty() && backup != old) return fail(changed);
    if (now.empty() && !backup.empty()) {
      if (!rename(bak, dst)) return false;
    } else if (now == sum) {
      if (!backup.empty() && !remove(bak, false)) return false;
      if (!log["job"].as_string().empty()) return save("done");
    } else if (now != old || !backup.empty())
      return fail(changed);
    if (!log["move"].as_bool() && !cleanup(temp(".tmp"), sum)) return false;
    return save("cancelled");
  }
  bool prepare(const S& p, const S& job, const S& sum, uint64_t size, bool move) {
    if (log["stage"].as_string() == "upload") return fail("busy");
    S old;
    if (!fingerprint(p, old)) return false;
    if (!old.empty() && !a["overwrite"].as_bool()) return fail("exists");
    log = J::object();
    log.set("card", card)
        .set("mode", int(req.mode))
        .set("path", p)
        .set("job", job)
        .set("old", old)
        .set("sha256", sum)
        .set("size", std::to_string(size))
        .set("move", move);
    if (!strcasecmp(temp(".tmp").c_str(), p.c_str()) || !strcasecmp(temp(".bak").c_str(), p.c_str()))
      return fail(invalid);
    Info t;
    if (!file(temp(".bak"), t, true)) return false;
    if (t.exists) return fail("exists");
    return true;
  }
  bool publish(const S& src) {
    S p = log["path"].as_string(), old = log["old"].as_string(), bak = temp(".bak");
    if (!verify(src, log["sha256"].as_string()) || !verify(p, old) || !live() || !save("publish"))
      return false;
    if (!old.empty() && !rename(p, bak)) return false;
    if (!rename(src, p)) {
      if (!old.empty() && !worker.cancelled && vol.identity() == card) rename(bak, p);
      return false;
    }
    if (!old.empty() && !remove(bak, false)) return false;
    if (log["job"].as_string().empty()) return vol.journal("") || fail("io_error");
    return save("done");
  }

  bool local(const S& op, const S& p, const S& src) {
    Info st;
    bool pair = (kChange && op == "move") || (kCopy && op == "copy");
    if (!inspect(p, st, pair || op == "write" || op == "append" || op == "mkdir", a["parents"].as_bool()))
      return false;
    if (kBrowse && op == "stat") {
      out = st.json();
      out.set("mtime", st.time ? J(st.time) : J());
      return true;
    }
    if ((kBrowse && op == "list") || (kFind && op == "find")) {
      if (!st.dir) return fail(invalid);
      return walk(p, kFind && op == "find", false);
    }
    out.set("path", p);
    if (kChange && op == "mkdir") {
      if (st.exists) return st.dir || fail("exists");
      return !Entry(physical(p)).make() || io();
    }
    if (kChange && op == "delete") {
      if (st.dir && a["recursive"].as_bool()) return walk(p, false, true);
      if (!remove(p, st.dir)) return false;
      out.set("deleted", 1);
      return true;
    }
    if (st.dir) return fail(invalid);
    if (kBrowse && op == "read") {
      uint64_t off = 0;
      if ((a.has("offset") && !count(a["offset"], off)) || off > st.size) return fail(bad);
      S text(std::min<uint64_t>(a["limit"].as_int(2048), st.size - off), ' ');
      if (!read(p, off, reinterpret_cast<uint8_t*>(text.data()), text.size())) return false;
      size_t end;
      if (!utf8(text, end, off + text.size() < st.size)) return fail("invalid_utf8");
      text.resize(end);
      while (J(text).dump().size() > 5400) {
        end = text.size() * 3 / 4;
        while ((text[end] & 0xc0) == 0x80) --end;
        text.resize(end);
      }
      out.set("text", std::move(text))
          .set("offset", std::to_string(off + end))
          .set("eof", off + end == st.size);
      return true;
    }
    if (kChecksum && op == "checksum") {
      Hash h;
      if (!scan(p, st.size, h)) return false;
      out.set("sha256", digest(h)).set("size", std::to_string(st.size));
      return true;
    }
    const auto& text = a["text"].as_string();
    auto bytes = reinterpret_cast<const uint8_t*>(text.data());
    if (kChange && op == "append") {
      if (!room(st.size + text.size(), text.size()) ||
          !write(p, st.size, bytes, text.size(), !st.exists, true))
        return false;
      out.set("size", std::to_string(st.size + text.size()));
      return true;
    }
    Info original;
    if (!kChange && !kCopy) return fail("unsupported");
    bool moving = kChange && op == "move";
    if (pair) {
      if (!inspect(src, original)) return false;
      if (!strcasecmp(p.c_str(), src.c_str()) ||
          (original.dir && p.size() > src.size() && p[src.size()] == '/' &&
           !strncasecmp(p.c_str(), src.c_str(), src.size())))
        return fail(invalid);
      if (original.dir && (!moving || st.exists)) return fail(invalid);
      if (moving && !st.exists) {
        if (!original.dir) out.set("size", std::to_string(original.size));
        return rename(src, p);
      }
    }
    if (st.exists && !a["overwrite"].as_bool()) return fail("exists");
    uint64_t n = pair ? original.size : text.size();
    if (!moving && !room(n, n)) return false;
    S sum = sha(text);
    if (moving && !fingerprint(src, sum)) return false;
    if (!prepare(p, "", sum, n, moving)) return false;
    S tmp = moving ? src : temp(".tmp");
    if (!moving) {
      if (!write(tmp, 0, bytes, text.size(), true)) return false;
      // Before yielding the volume, record the unfinished copy outside it.
      if (kCopy && pair && !save("copying")) {
        cleanup(tmp, sha(""));
        return false;
      }
      if (kCopy && pair) {
        Hash h;
        if (!scan(src, n, h, tmp)) {
          log.set("partial", digest(h));
          if (save("cancelled") && !worker.cancelled && vol.identity() == card)
            cleanupCancelled();
          return false;
        }
        log.set("sha256", digest(h));
      }
    }
    if (!publish(tmp)) {
      if (!moving && log["stage"].as_string() != "publish") {
        log.set("partial", log["sha256"]);
        // If NVS failed before publication, this worker can still verify its
        // own completed temporary file and release it safely.
        save("cancelled");
        if (!worker.cancelled && vol.identity() == card) cleanupCancelled();
      }
      return false;
    }
    out.set("size", std::to_string(n));
    return true;
  }

  bool transfer(const S& p, S& active, S& binding, uint64_t& progress, Hash& hash) {
    const auto& name = req.name;
    const auto& job = a["job"].as_string();
    const auto& expected = a["card"].as_string();
    bool upload = kUpload && a["direction"].as_string() == "upload", opening = name == "@open";
    if (!upload && !kDownload) return fail("unsupported");
    if (!hex(job, 32) || (!upload && a["direction"].as_string() != "download") || !a["card"].is_string() ||
        (a.has("overwrite") && !a["overwrite"].is_bool()))
      return fail(bad);
    if (!expected.empty() && expected != card) return fail("card_changed");
    if (!opening && expected.empty()) return fail(bad);
    uint64_t off, size = 0;
    S sum = a["sha256"].as_string();
    if (!number(a["offset"].as_string(), off) || (expected.empty() && off)) return fail(bad);
    if (upload || !opening || !expected.empty()) {
      if (!number(a["size"].as_string(), size) || !hex(sum, 64) || off > size) return fail(bad);
    }
    if (opening) {
      if (!hex(a["prefix"].as_string(), 64)) return fail(bad);
      if (!off && a["prefix"].as_string() != sha("")) return fail("checksum_mismatch");
      if (upload) {
        if (log["job"].as_string() == job) {
          if (!sameCard()) return false;
          if (log["stage"].as_string() == "cancelled") return fail("cancelled");
          if (log["path"].as_string() != p || log["sha256"].as_string() != sum ||
              log["size"].as_string() != std::to_string(size))
            return fail(changed);
          if (log["stage"].as_string() == "done") {
            if (!verify(p, sum)) return false;
            out.set("done", true).set("sha256", sum).set("size", std::to_string(size));
            return true;
          }
          if (log["stage"].as_string() != "upload" || !verify(p, log["old"].as_string())) return false;
        } else {
          // A resume must never create a fresh target after losing our record.
          if (!expected.empty()) return fail(changed);
          if (!room(size, size) || !prepare(p, job, sum, size, false)) return false;
          S tmp = temp(".tmp");
          if (!write(tmp, 0, nullptr, 0, true)) return false;
          if (!save("upload")) {
            cleanup(tmp, sha(""));
            return false;
          }
        }
      } else {
        Info st;
        if (!file(p, st)) return false;
        S actual;
        if (!fingerprint(p, actual)) return false;
        if (!expected.empty() && (size != st.size || sum != actual)) return fail(changed);
        size = st.size;
        sum = actual;
      }
    }
    S key = sha(job + p + "\n" + card + sum + std::to_string(size) + std::to_string(int(req.mode)) +
                a["direction"].as_string());
    if (!opening && (active != job || binding != key || progress != off)) return fail("invalid_offset");
    if (upload && (log["job"].as_string() != job || log["stage"].as_string() != "upload"))
      return fail("cancelled");
    S data = upload ? temp(".tmp") : p;
    Info st;
    if (!file(data, st)) return false;
    if (st.size > size || st.size < off || (!upload && st.size != size)) return fail(changed);
    if (opening) {
      Hash prefix;
      if (!scan(data, off, prefix)) return false;
      if (digest(prefix) != a["prefix"].as_string()) return fail("checksum_mismatch");
      // A lost ACK can leave one unconfirmed block on disk. Never truncate
      // the partial file. Re-send at the common offset and verify at finish.
      if (upload && st.size - off > block) return fail(changed);
      if (upload && !room(size, size - st.size)) return false;
      active = job;
      binding = key;
      hash = prefix;
      progress = off;
      out.set("size", std::to_string(size))
          .set("offset", std::to_string(off))
          .set("card", card)
          .set("sha256", sum);
      return true;
    }
    if (name == "@finish") {
      if (size != off || digest(hash) != sum) return fail("checksum_mismatch");
      if (upload ? !publish(data) : !verify(p, sum)) return false;
      active.clear();
      out.set("sha256", sum).set("size", std::to_string(size));
      return true;
    }
    if ((upload ? name != "@write" : name != "@read") || !integer(a["limit"], 1, block)) return fail(bad);
    size_t n = a["limit"].as_int();
    if (n > size - off) return fail(bad);
    if (upload) {
      if (req.data.size() != n) return fail(bad);
      if (st.size > off) {
        if (st.size > off + n) return fail(changed);
        std::vector<uint8_t> previous(st.size - off);
        if (!read(data, off, previous.data(), previous.size())) return false;
        if (!std::equal(previous.begin(), previous.end(), req.data.begin())) return fail(changed);
      }
      if (!write(data, off, req.data.data(), n, false)) return false;
      hash.update(req.data.data(), n);
    } else {
      reply.data.resize(n);
      if (!read(data, off, reply.data.data(), n)) {
        reply.data.clear();
        return false;
      }
      hash.update(reply.data.data(), n);
    }
    progress += n;
    out.set("offset", std::to_string(progress));
    return true;
  }

  bool validate(const S& op) {
    V fields;
    if (kBrowse && op == "status")
      fields = "";
    else if ((kBrowse && op == "stat") || (kChecksum && op == "checksum"))
      fields = " path ";
    else if (kBrowse && op == "read")
      fields = " path offset limit ";
    else if (kBrowse && op == "list")
      fields = " path cursor limit ";
    else if (kFind && op == "find")
      fields = " path cursor limit pattern depth ";
    else if (kChange && op == "delete")
      fields = " path recursive ";
    else if (kChange && op == "mkdir")
      fields = " path parents ";
    else if (kChange && op == "write")
      fields = " path text overwrite ";
    else if (kChange && op == "append")
      fields = " path text ";
    else if ((kChange && op == "move") || (kCopy && op == "copy"))
      fields = " source destination overwrite ";
    else
      return fail("unsupported");
    for (const auto& kv : a.members()) {
      auto& k = kv.first;
      auto& v = kv.second;
      if (k.find(' ') != S::npos || fields.find(" " + k + " ") == V::npos) return fail(bad);
      if (k == "limit") {
        if (!integer(v, 1, op == "read" ? 2048 : 32)) return fail(bad);
      } else if (k == "depth") {
        if (!integer(v, 0, 16)) return fail(bad);
      } else if (k == "overwrite" || k == "parents" || k == "recursive") {
        if (!v.is_bool()) return fail(bad);
      } else if (k != "offset" && !v.is_string())
        return fail(bad);
    }
    if (op == "find" || op == "write" || op == "append") {
      const J& value = a[op == "find" ? "pattern" : "text"];
      size_t end;
      if (!value.is_string() || !utf8(value.as_string(), end)) return fail(bad);
      if (value.as_string().size() > 2048) return fail("too_large");
    }
    return true;
  }
  bool execute(S& active, S& binding, uint64_t& progress, Hash& hash) {
    if (!writable && req.mode != FileMode::ReadOnly) return fail("disabled");
    if (!a.is_object()) return fail(bad);
    bool internal = !req.name.empty() && req.name[0] == '@';
    if (!internal && req.name.compare(0, 8, "storage.") != 0) return fail("unsupported");
    S op = internal ? req.name : req.name.substr(8);
    if (!internal && !validate(op)) return false;
    card = vol.identity();
    if (kBrowse && op == "status") {
      if (!card.empty()) out = vol.capacity();
      for (auto k : {"fs", "free", "total", "max_file"})
        if (!out.has(k)) out.set(k, nullptr);
      J pending;
      S raw = vol.journal();
      if (!raw.empty() && (!json::parse(raw, pending) || pending["stage"].as_string() == "publish" ||
                           pending["partial"].is_string() || pending["retained"].as_bool()))
        out.set("recovery_pending", true);
      out.set("mode", sandbox    ? "sandbox"
                      : writable ? "full"
                                 : "read_only")
          .set("present", !card.empty())
          .set("ready", !card.empty());
      return true;
    }
    bool change = op == "write" || op == "append" || op == "move" || op == "copy" || op == "delete" ||
                  op == "mkdir" || op == "@write" || (internal && a["direction"].as_string() == "upload");
    if (!writable && change && op != "@cancel") return fail("read_only");
    if (worker.cancelled) return fail("cancelled");
    if (internal || change) {
      S raw = vol.journal();
      if (!raw.empty() && (!json::parse(raw, log) || !log.is_object() || !log["stage"].is_string() ||
                           !valid(log["path"].as_string())))
        return fail("io_error");
    }
    if (kUpload && op == "@cancel") {
      S job = a["job"].as_string();
      if (!hex(job, 32)) return fail(bad);
      bool current = active == job;
      if (current) active.clear();
      if (log["job"].as_string() != job || log["stage"].as_string() != "upload") return true;
      log.set("partial", current ? digest(hash) : log["sha256"].as_string());
      if (!save("cancelled")) return false;
      if (card.empty() || !writable || !sameCard()) return true;
      return cleanupCancelled();
    }
    if (card.empty()) return fail("no_card");
    if (!mountLength || root.front() != '/') return fail("io_error");
    if (worker.paused && !yield()) return false;
    if ((kChange || kCopy || kUpload) && (change || op == "@recover") && !recover()) return false;
    if (op == "@recover") return true;
    bool pair = op == "copy" || op == "move";
    auto& p = a[pair ? "destination" : "path"].as_string();
    auto& src = a["source"].as_string();
    if (!fits(p) || (pair && (!fits(src) || src == "/")) ||
        (p == "/" && (internal || (change && op != "mkdir"))))
      return fail(invalid);
    if (sandbox) {
      Info top;
      if (!inspect("/", top, true)) return false;
      if (!top.exists) {
        if (op == "write" || op == "append" || op == "mkdir" || (op == "@open" && change)) {
          if (Entry(root).make()) return io();
        } else if (p == "/" && op == "stat") {
          out.set("type", "directory").set("size", nullptr).set("mtime", nullptr);
          return true;
        } else if (p == "/" && (op == "list" || op == "find")) {
          if (a.has("cursor")) return fail("invalid_cursor");
          out.set("entries", J::array()).set("cursor", nullptr);
          return true;
        } else
          return fail("not_found");
      } else if (!top.dir)
        return fail(invalid);
    }
    if (internal)
      return (kUpload || kDownload) ? transfer(p, active, binding, progress, hash) : fail("unsupported");
    return local(op, p, src);
  }
};
}  // namespace

FileReply Files::run(const FileRequest& req) {
  FileReply reply;
  Operation op(volume_, *this, req, reply);
  if (!op.execute(job_, binding_, offset_, hash_) && reply.error.empty()) reply.error = "io_error";
  return reply;
}
}  // namespace hg
#else
hg::FileReply hg::Files::run(const FileRequest&) {
  FileReply r;
  r.error = "unsupported";
  return r;
}
#endif
