// Cardputer v1.1. Do not mount at startup or share the SDMMC log volume.
#include "port_outbox.hpp"
#include "port_files.hpp"
#include "esp_vfs_fat.h"
#include "hg/outbox.hpp"
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "nvs.h"
#include "psa/crypto.h"

namespace hgp {
namespace {
constexpr auto& kDir = kOutboxDir;

class CardStore final : public hg::OutboxStore {
  DIR* dir_ = nullptr;
  int fd_ = -1;
  bool writing_ = false;
  psa_key_id_t key_ = PSA_KEY_ID_NULL;

  using Path = char[sizeof(kDir) + kName];
  static bool path(Path& out, const char* name) {
    size_t n = strnlen(name, kName);
    if (!n || n >= kName || name[0] == '.' ||
        strspn(name, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ.") != n || name[n-1] == '.') return false;
    memcpy(out, kDir, sizeof(kDir)-1);
    out[sizeof(kDir)-1] = '/';
    memcpy(out + sizeof(kDir), name, n+1);
    return true;
  }

 public:
  bool mount() override {
    CardGuard guard;
    return mount_outbox();
  }

  uint32_t identity() override {
    CardGuard guard;
    return outbox_card();
  }

  bool random(uint8_t* p, size_t n) override {
    return psa_generate_random(p,n) == PSA_SUCCESS;
  }
  bool eof() override {
    CardGuard guard;
    uint8_t extra;
    return fd_ >= 0 && outbox_card() && ::read(fd_, &extra, 1) == 0;
  }
  bool publish(const char* from, const char* to) override {
    CardGuard guard;
    Path src, dst;
    struct stat st{};
    return outbox_card() && fd_ < 0 && key_ != PSA_KEY_ID_NULL && path(src,from) && path(dst,to) &&
           stat(dst,&st) != 0 && errno == ENOENT && rename(src,dst) == 0;
  }

  bool unmount() override {
    CardGuard guard;
    bool ok = close_locked();
    if (dir_ && closedir(dir_) != 0) ok = false;
    dir_ = nullptr;
    if (key_ != PSA_KEY_ID_NULL) {
      if (psa_destroy_key(key_) != PSA_SUCCESS) ok = false;
      key_ = PSA_KEY_ID_NULL;
    }
    card_users().scanning = false;
    return release_outbox() && ok;
  }

  bool unlock(bool create) override {
    CardGuard guard;
    if (!outbox_card() || psa_crypto_init() != PSA_SUCCESS) return false;
    if (key_ != PSA_KEY_ID_NULL) return true;
    nvs_handle_t ns;
    if (nvs_open("hgoutbox", create ? NVS_READWRITE : NVS_READONLY, &ns) != ESP_OK) return false;
    uint8_t secret[32];
    size_t n = sizeof(secret);
    auto rc = nvs_get_blob(ns, "key", secret, &n);
    if (rc == ESP_ERR_NVS_NOT_FOUND && create && psa_generate_random(secret, sizeof(secret)) == PSA_SUCCESS) {
      rc = nvs_set_blob(ns, "key", secret, sizeof(secret));
      if (rc == ESP_OK) rc = nvs_commit(ns);
      n = sizeof(secret);
    }
    nvs_close(ns);
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    bool ok = rc == ESP_OK && n == sizeof(secret) &&
              psa_import_key(&attr, secret, sizeof(secret), &key_) == PSA_SUCCESS;
    psa_reset_key_attributes(&attr);
    explicit_bzero(secret, sizeof(secret));
    return ok;
  }

  bool scan() override {
    CardGuard guard;
    if (!outbox_card()) return false;
    if (dir_) { closedir(dir_); dir_ = nullptr; card_users().scanning = false; }
    if (key_ == PSA_KEY_ID_NULL) return false;
    if (mkdir(kDir,0700) != 0 && errno != EEXIST) return false;
    dir_ = opendir(kDir);
    card_users().scanning = dir_ != nullptr;
    return dir_ != nullptr;
  }

  Next next(char (&name)[kName]) override {
    CardGuard guard;
    if (!dir_ || !outbox_card()) return Next::Error;
    errno = 0;
    const auto* e = readdir(dir_);
    if (!e) {
      bool end = errno == 0;
      int rc = closedir(dir_);
      card_users().scanning = false;
      dir_ = nullptr;
      return end && rc == 0 ? Next::End : Next::Error;
    }
    if (strnlen(e->d_name, kName) == kName) return Next::Error;
    strcpy(name, e->d_name);
    return Next::Name;
  }

  bool open_file(const char* name, bool create) override {
    CardGuard guard;
    Path p;
    if (!outbox_card() || key_ == PSA_KEY_ID_NULL || fd_ >= 0 || !path(p, name)) return false;
    if (create && mkdir(kDir, 0700) != 0 && errno != EEXIST) return false;
    fd_ = ::open(p, create ? O_WRONLY | O_CREAT | O_EXCL : O_RDONLY, 0600);
    if (fd_ >= 0) card_users().file = p;
    writing_ = create;
    return fd_ >= 0;
  }

  bool read(void* data, size_t n) override {
    CardGuard guard;
    return fd_ >= 0 && outbox_card() && !writing_ && ::read(fd_, data, n) == static_cast<ssize_t>(n);
  }
  bool write(const void* data, size_t n) override {
    CardGuard guard;
    return fd_ >= 0 && outbox_card() && writing_ && ::write(fd_, data, n) == static_cast<ssize_t>(n);
  }
  bool sync_file() override {
    CardGuard guard;
    return fd_ >= 0 && writing_ && outbox_card() && fsync(fd_) == 0;
  }
  bool reserve() override {
    CardGuard guard;
    uint64_t total = 0, free = 0;
    return outbox_card() && esp_vfs_fat_info("/outbox", &total, &free) == ESP_OK && free >= 256 * 1024;
  }
  bool length(uint32_t& bytes) override {
    CardGuard guard;
    struct stat st{};
    if (fd_ < 0 || !outbox_card() || fstat(fd_, &st) || st.st_size < 0 || st.st_size > INT32_MAX)
      return false;
    bytes = st.st_size;
    return true;
  }
  bool seek(uint32_t off) override {
    CardGuard guard;
    return fd_ >= 0 && outbox_card() && lseek(fd_, off, SEEK_SET) == static_cast<off_t>(off);
  }
  bool resume(const char* name, uint32_t off) override {
    CardGuard guard;
    Path p;
    if (!outbox_card() || key_ == PSA_KEY_ID_NULL || fd_ >= 0 || !path(p, name)) return false;
    fd_ = ::open(p, O_RDWR);
    if (fd_ < 0) return false;
    card_users().file = p;
    writing_ = true;
    struct stat st{};
    if (!fstat(fd_, &st) && st.st_size >= 0 && static_cast<uint64_t>(st.st_size) >= off &&
        lseek(fd_, off, SEEK_SET) == static_cast<off_t>(off) && ftruncate(fd_, off) == 0) return true;
    close_locked();
    return false;
  }
  bool close_file() override {
    CardGuard guard;
    return close_locked();
  }

  bool close_locked() {
    if (fd_ < 0) return true;
    bool ok = !writing_ || (outbox_card() && fsync(fd_) == 0);
    int rc = close(fd_);
    fd_ = -1;
    card_users().file.clear();
    return ok && rc == 0;
  }
  bool remove_file(const char* name) override {
    CardGuard guard;
    Path p;
    return outbox_card() && key_ != PSA_KEY_ID_NULL && fd_ < 0 && path(p, name) && unlink(p) == 0;
  }

  bool crypt(bool seal, const uint8_t (&nonce)[kNonce], const uint8_t* aad, size_t aad_size,
             const uint8_t* input, size_t size, uint8_t* output, size_t capacity) override {
    if (key_ == PSA_KEY_ID_NULL || (!seal && size < kTag)) return false;
    size_t written = 0;
    auto fn = seal ? psa_aead_encrypt : psa_aead_decrypt;
    return fn(key_, PSA_ALG_GCM, nonce, kNonce, aad, aad_size, input, size, output, capacity,
              &written) == PSA_SUCCESS && written == (seal ? size + kTag : size - kTag);
  }
};
}  // namespace

hg::OutboxStore* cardputer_outbox() {
  static CardStore store;
  return &store;
}
}  // namespace hgp
