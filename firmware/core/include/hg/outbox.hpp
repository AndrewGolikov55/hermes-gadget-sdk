#pragma once

#include <cstddef>
#include <cstdint>
#include "hg/crypto.hpp"

namespace hg {

// Optional, single-owner filesystem for the outbox. No card data is trusted.
// The caller must opt in before creating a key, directory or file.
struct OutboxStore {
  enum class Next { Name, End, Error };
  static constexpr size_t kName = 32, kNonce = 12, kTag = 16;
  virtual uint32_t identity() = 0; // zero means media offline
  virtual bool random(uint8_t*, size_t) = 0;
  virtual bool publish(const char* from, const char* to) = 0;
  virtual bool eof() = 0;
  virtual bool mount() = 0;
  virtual bool unmount() = 0;
  virtual bool unlock(bool create) = 0;
  virtual bool scan() = 0;
  virtual Next next(char (&name)[kName]) = 0;
  virtual bool open_file(const char* name, bool exclusive_create) = 0;
  virtual bool read(void* data, size_t size) = 0;
  virtual bool write(const void* data, size_t size) = 0;
  virtual bool sync_file() = 0;
  virtual bool length(uint32_t& bytes) = 0;
  virtual bool seek(uint32_t offset) = 0;
  virtual bool resume(const char* name, uint32_t offset) = 0;
  virtual bool reserve() = 0;
  virtual bool close_file() = 0;  // includes sync on writes
  virtual bool remove_file(const char* name) = 0;
  // AES-256-GCM. Distinct input and output, tag appended to ciphertext.
  virtual bool crypt(bool seal, const uint8_t (&nonce)[kNonce], const uint8_t* aad, size_t aad_size,
                     const uint8_t* input, size_t size, uint8_t* output, size_t capacity) = 0;
 protected:
  ~OutboxStore() = default;
};

struct Route { std::string server, token; };
struct Claim {
  std::string id, route, digest;
  uint32_t size = 0;
  bool voice = false, attempted = false, toggle = false;
};

class Outbox {
 public:
  explicit Outbox(OutboxStore& s) : sd_(s) {}
  bool recover(const Route& r, uint64_t watermark=0);
  uint64_t sequence() const { return first_; }
  bool ready() { return card_ && sd_.identity() == card_; }
  bool draft(std::string_view text);
  const std::string& draft_id() const { return draft_id_; }
  const std::string& saved_draft() const { return saved_; }
  bool enqueue(std::string_view text, bool promote=true);
  bool begin_voice(bool toggle=false);
  void interrupt();
  bool scanning() const { return scanning_; }
  bool scan_step();
  bool pending() const { return pending_!=0; }
  uint32_t recovered_bytes() const { return recovered_; }
  bool resolve(bool send);
  bool append(const uint8_t* data, size_t n);
  bool finish();
  void cancel();
  bool head(Claim&);
  bool mark_attempt(const Claim&);
  bool retire(const Claim&);
  uint32_t count() const { return count_; }
  bool read(const Claim&, uint32_t offset, uint8_t* data, size_t n);
  void stop_read();
  std::string recording_id() const { return crypto::hex(record_.id, 16); }
  const std::string& route() const { return route_.token; }
  static constexpr size_t kBlock = 1280;
 private:
  // Fixed LE format for the S3. Each block authenticates this entire header.
  struct Header {
    uint64_t seq = 0, parent = 0;
    crypto::Digest binding{};
    uint8_t id[16]{};
    uint32_t card = 0;
    char kind = 0;
    uint8_t version = 1, reserved[2]{};
  };
  static_assert(sizeof(Header) == 72);
  struct Aad { Header header; uint32_t index, bytes; };
  OutboxStore& sd_;
  Route route_;
  crypto::Digest binding_{};
  Header record_{};
  uint64_t pending_=0;
  uint32_t recovered_=0, valid_=0, length_=0;
  bool scanning_=false, scanned_=false;
  crypto::Sha256 pcm_;
  bool footer(Claim* claim);
  bool close_toggle();
  uint64_t watermark_=0;
  uint64_t last_ = 0, first_ = 0, draft_ = 0;
  uint32_t card_ = 0, count_ = 0, index_ = 0, total_ = 0;
  bool writing_ = false, reading_ = false, attempted_ = false;
  std::string saved_, draft_id_;
  uint8_t sealed_[kBlock + OutboxStore::kTag], plain_[kBlock];
  size_t buffered_ = 0, cursor_ = 0;
  static std::string file(uint64_t seq, char ext);
  bool begin(char kind, bool promote=true);
  bool block(const uint8_t* data, size_t n);
  bool open(uint64_t seq, char ext);
  int next_block();
  bool verify(uint64_t seq, char ext, Claim* c);
  bool inventory();
  bool matches(const Claim& c);
};
}  // namespace hg
