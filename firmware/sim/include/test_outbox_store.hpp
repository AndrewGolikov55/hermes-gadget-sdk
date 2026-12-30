#pragma once
// Memory-only fault injection for synthetic tests. Never use for user data.
// This checks framing with a checksum, NOT the ESP-IDF authenticated encryption.
#include <algorithm>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include "hg/outbox.hpp"
#include "hg/crypto.hpp"

struct TestOutboxStore : hg::OutboxStore {
  using Bytes = std::vector<uint8_t>;
  std::map<std::string, Bytes> files;
  decltype(files)::iterator it;
  Bytes* file = nullptr;
  size_t pos = 0, peak = 0;
  int budget = -1;
  uint32_t card = 1;
  uint64_t counter = 0;
  bool writing = false;

  bool mutate() { return card && (budget < 0 || (budget > 0 && --budget >= 0)); }
  void reboot() { budget = -1; file = nullptr; }
  bool mount() override { return card != 0; }
  uint32_t identity() override { return card; }
  bool unmount() override { file = nullptr; return true; }
  bool unlock(bool) override { return mount(); }
  bool random(uint8_t* p, size_t n) override {
    memset(p, 0, n);
    ++counter;
    memcpy(p, &counter, std::min(n, sizeof counter));
    return true;
  }
  bool scan() override { it = files.begin(); return mount(); }
  Next next(char (&out)[kName]) override {
    if (!card) return Next::Error;
    if (it == files.end()) return Next::End;
    if (it->first.size() >= kName) return Next::Error;
    strcpy(out, it++->first.c_str());
    return Next::Name;
  }
  bool open_file(const char* name, bool create) override {
    if (!card || file || bool(files.count(name)) == create || (create && !mutate())) return false;
    file = &files[name]; pos = 0; writing = create;
    return true;
  }
  bool read(void* out, size_t n) override {
    if (!card || !file || pos + n > file->size()) return false;
    memcpy(out, file->data()+pos, n); pos += n;
    return true;
  }
  bool eof() override { return card && file && file->size() == pos; }
  bool write(const void* data, size_t n) override {
    if (!file || !mutate()) return false;
    auto p = static_cast<const uint8_t*>(data);
    file->insert(file->end(), p, p+n);
    return true;
  }
  int syncs = 0;
  bool sync_file() override { ++syncs; return mutate(); }
  bool reserve() override { return card!=0; }
  bool length(uint32_t& bytes) override {
    if (!file) return false;
    bytes=file->size(); return true;
  }
  bool seek(uint32_t off) override { pos=off; return file && pos<=file->size(); }
  bool resume(const char* name,uint32_t off) override {
    if (!mutate() || !open_file(name,false) || !seek(off)) return false;
    file->resize(off); writing=true; return true;
  }
  bool close_file() override {
    bool ok = !file || !writing || mutate();
    file = nullptr;
    return ok;
  }
  bool publish(const char* from, const char* to) override {
    if (!mutate() || !files.count(from) || files.count(to)) return false;
    files[to] = std::move(files[from]); files.erase(from);
    return true;
  }
  bool remove_file(const char* name) override { return mutate() && files.erase(name); }
  bool crypt(bool seal, const uint8_t (&nonce)[kNonce], const uint8_t* aad, size_t len,
             const uint8_t* in, size_t n, uint8_t* out, size_t cap) override {
    if (!seal && n < kTag) return false;
    auto plain = seal ? n : n-kTag;
    if (cap < plain + (seal ? kTag : 0)) return false;
    peak = std::max(peak, plain);
    hg::crypto::Sha256 hash;
    hash.update(nonce,kNonce); hash.update(aad,len); hash.update(in,plain);
    auto digest = hash.finish();
    if (!seal && memcmp(in+plain,digest.data(),kTag)) return false;
    if (plain) memcpy(out,in,plain);
    if (seal) memcpy(out+plain,digest.data(),kTag);
    return true;
  }
};
