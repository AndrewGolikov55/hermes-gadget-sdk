#include "hg/outbox.hpp"
#include <algorithm>
#include <cstring>

namespace hg {
namespace {
constexpr uint32_t kMaxVoice = 1920000;
void wav_header(crypto::Sha256& h, uint32_t n) {
  uint8_t wav[44] = {'R','I','F','F',0,0,0,0,'W','A','V','E','f','m','t',' ',16,0,0,0,
                     1,0,1,0,0x80,0x3e,0,0,0,0x7d,0,0,2,0,16,0,'d','a','t','a'};
  for (int i=0; i<4; ++i) {
    wav[4+i] = (n+36) >> (i*8);
    wav[40+i] = n >> (i*8);
  }
  h.update(wav, sizeof wav);
}
}

std::string Outbox::file(uint64_t seq, char ext) {
  std::string s(18,'0');
  s[16]='.'; s[17]=ext;
  for (int i=15; i>=0; --i, seq >>= 4) s[i]="0123456789ABCDEF"[seq & 15];
  return s;
}

bool Outbox::inventory() {
  if (!ready() || !sd_.scan()) return false;
  first_=draft_=count_=0;
  last_=watermark_;
  attempted_=false;
  char name[OutboxStore::kName];
  for (;;) {
    auto step=sd_.next(name);
    if (step==OutboxStore::Next::End) return true;
    if (step==OutboxStore::Next::Error) return false;
    if (strlen(name)!=18 || name[16]!='.' || !strchr("TDAQ",name[17])) continue;
    uint64_t seq=0;
    for (int i=0;i<16;++i) {
      const char* digits="0123456789ABCDEF";
      const char* p=strchr(digits,name[i]);
      if (!p) { seq=0; break; }
      seq=seq*16+static_cast<unsigned>(p-digits);
    }
    if (!seq) continue;
    last_=std::max(last_,seq);
    if (name[17]=='D') draft_=std::max(draft_,seq);
    if (name[17]!='Q' && name[17]!='A') continue;
    if (seq==first_ || count_==UINT32_MAX) return false;
    ++count_;
    if (!first_ || first_>seq) { first_=seq; attempted_=name[17]=='A'; }
  }
}

bool Outbox::recover(const Route& r, uint64_t watermark) {
  watermark_=watermark;
  stop_read();
  if (writing_) return false;
  saved_.clear(); draft_id_.clear();
  route_=r;
  crypto::Sha256 hash;
  hash.update(r.token); hash.update(r.server);
  binding_=hash.finish();
  card_=sd_.identity();
  if (r.token.size()!=32 || r.server.empty() || !inventory()) return false;
  if (first_ && !verify(first_,attempted_?'A':'Q',nullptr)) return false;
  if (draft_) {
    // If a reset interrupted promotion, a committed text record consumes the
    // previous draft. Never auto-submit a draft on its own.
    if (!verify(draft_,'D',nullptr)) return false;
    // A reset after publishing D but before unlinking its predecessor must
    // not resurrect the predecessor once the new draft has been promoted.
    const auto prior=record_.parent;
    if (prior && prior<draft_) {
      auto name=file(prior,'D');
      if (!sd_.scan()) return false;
      bool exists=false;
      char candidate[OutboxStore::kName];
      for (;;) {
        auto step=sd_.next(candidate);
        if (step==OutboxStore::Next::End) break;
        if (step==OutboxStore::Next::Error) return false;
        if (candidate==name) exists=true;
      }
      if (exists && (!verify(prior,'D',nullptr) || !ready() || !sd_.remove_file(name.c_str()) ||
                     !verify(draft_,'D',nullptr))) return false;
    }
    uint64_t promoted=0;
    if (draft_ < last_) {
      // Only the most recent text can consume this still-present draft.
      if (!sd_.scan()) return false;
      char name[OutboxStore::kName];
      for (;;) {
        auto step=sd_.next(name);
        if (step==OutboxStore::Next::End) break;
        if (step==OutboxStore::Next::Error) return false;
        if (strlen(name)!=18 || name[16]!='.' || (name[17]!='Q' && name[17]!='A')) continue;
        if (strncmp(name,file(draft_,'D').c_str(),16)<=0) continue;
        Header h{};
        if (!sd_.open_file(name,false)) return false;
        bool ok=sd_.read(&h,sizeof h);
        if (!sd_.close_file() || !ok) return false;
        if (h.parent==draft_ && h.kind=='X' && file(h.seq,name[17])==name) {
          if (!verify(h.seq,name[17],nullptr)) return false;
          promoted=h.seq;
        }
      }
    }
    if (promoted) {
      saved_.clear(); draft_id_.clear();
      if (!ready() || !sd_.remove_file(file(draft_,'D').c_str())) return false;
      draft_=0;
    }
  }
  return true;
}

bool Outbox::begin(char kind, bool promote) {
  if (writing_ || !ready() || last_==UINT64_MAX) return false;
  stop_read();
  record_=Header{};
  record_.seq=++last_;
  record_.parent=kind=='V' || !promote?0:draft_;
  record_.binding=binding_; record_.card=card_; record_.kind=kind;
  if (!sd_.random(record_.id,16) || !sd_.open_file(file(last_,'T').c_str(),true)) return false;
  writing_=true; index_=total_=0;
  if (sd_.write(&record_,sizeof record_)) return true;
  cancel();
  return false;
}

bool Outbox::block(const uint8_t* data, size_t n) {
  uint8_t nonce[OutboxStore::kNonce];
  Aad aad{record_,index_++,static_cast<uint32_t>(n)};
  return sd_.random(nonce,sizeof nonce) &&
         sd_.crypt(true,nonce,reinterpret_cast<const uint8_t*>(&aad),sizeof aad,data,n,sealed_,sizeof sealed_) &&
         sd_.write(&aad.bytes,sizeof aad.bytes) && sd_.write(nonce,sizeof nonce) &&
         sd_.write(sealed_,n+OutboxStore::kTag);
}

bool Outbox::begin_voice() { return begin('V'); }

bool Outbox::append(const uint8_t* data, size_t n) {
  if (!writing_ || !n || n>kBlock || !ready() || total_+n>kMaxVoice ||
      (record_.kind=='V' && n%2) || !block(data,n)) {
    cancel();
    return false;
  }
  total_+=n;
  return true;
}

void Outbox::cancel() {
  if (!writing_) return;
  writing_=false;
  sd_.close_file();
  if (ready()) sd_.remove_file(file(last_,'T').c_str());
}

bool Outbox::finish() {
  if (!writing_) return false;
  if ((!total_ && record_.kind!='D') || !ready() || !block(plain_,0)) { cancel(); return false; }
  writing_=false;
  bool draft=record_.kind=='D';
  auto temp=file(last_,'T'), final=file(last_,draft?'D':'Q');
  if (!sd_.close_file() || !ready() || !sd_.publish(temp.c_str(),final.c_str())) return false;
  if (draft || (record_.kind=='X' && record_.parent)) {
    if (draft_ && !sd_.remove_file(file(draft_,'D').c_str())) {
      // A committed item already exists. Do not tell the editor to enqueue it again.
      if (!draft) { saved_.clear(); ++count_; if (!first_) first_=last_; }
      card_=0;
      return !draft;
    }
    draft_=draft?last_:0;
    draft_id_=draft?recording_id():std::string{};
    saved_.clear();
  }
  if (!draft) { ++count_; if (!first_) first_=last_; }
  return true;
}

bool Outbox::draft(std::string_view s) {
  if (s.size()>1024 || !begin('D')) return false;
  if (!s.empty() && !append(reinterpret_cast<const uint8_t*>(s.data()),s.size())) return false;
  if (!finish()) return false;
  saved_.assign(s);
  return true;
}

bool Outbox::enqueue(std::string_view s, bool promote) {
  if (s.empty() || s.size()>1024 || s.front()=='/' || !begin('X',promote)) return false;
  return append(reinterpret_cast<const uint8_t*>(s.data()),s.size()) && finish();
}

bool Outbox::open(uint64_t seq, char ext) {
  if (!ready() || writing_ || reading_ || !sd_.open_file(file(seq,ext).c_str(),false)) return false;
  reading_=true; index_=total_=0; buffered_=cursor_=0;
  if (sd_.read(&record_,sizeof record_) && record_.version==1 && record_.seq==seq &&
      record_.binding==binding_ && record_.card==card_ &&
      (ext=='D'?record_.kind=='D':(record_.kind=='X' || record_.kind=='V'))) return true;
  stop_read();
  return false;
}

int Outbox::next_block() {
  Aad aad{record_,index_++,0};
  uint8_t nonce[OutboxStore::kNonce];
  if (!sd_.read(&aad.bytes,sizeof aad.bytes) || aad.bytes>kBlock ||
      !sd_.read(nonce,sizeof nonce) || !sd_.read(sealed_,aad.bytes+OutboxStore::kTag) ||
      !sd_.crypt(false,nonce,reinterpret_cast<const uint8_t*>(&aad),sizeof aad,
                 sealed_,aad.bytes+OutboxStore::kTag,plain_,sizeof plain_)) return -1;
  if (!aad.bytes && !sd_.eof()) return -1;
  return static_cast<int>(aad.bytes);
}

void Outbox::stop_read() {
  if (reading_) sd_.close_file();
  reading_=false;
}

bool Outbox::verify(uint64_t seq, char ext, Claim* c) {
  stop_read();
  if (!open(seq,ext)) return false;
  const bool voice=record_.kind=='V';
  std::string draft;
  int n;
  while ((n=next_block())>0) {
    total_+=n;
    if (total_>(voice?kMaxVoice:1024u) || (voice && n%2)) { n=-1; break; }
    if (ext=='D') draft.append(reinterpret_cast<char*>(plain_),n);
  }
  auto size=total_;
  auto id=recording_id();
  stop_read();
  if (n!=0 || (!size && ext!='D')) return false;
  if (ext=='D') { saved_=std::move(draft); draft_id_=id; }
  if (!c) return true;
  crypto::Sha256 sha;
  if (voice) wav_header(sha,size);
  if (!open(seq,ext)) return false;
  while ((n=next_block())>0 && total_+n<=size) { sha.update(plain_,n); total_+=n; }
  stop_read();
  if (n!=0 || size!=total_ || id!=recording_id()) return false;
  auto hash=sha.finish();
  *c={id,route_.token,crypto::hex(hash.data(),hash.size()),size,voice,ext=='A'};
  return true;
}

bool Outbox::head(Claim& c) {
  return first_ && !writing_ && verify(first_,attempted_?'A':'Q',&c);
}

bool Outbox::matches(const Claim& c) {
  Claim actual;
  return head(actual) && c.id==actual.id && c.route==actual.route && c.size==actual.size &&
         c.voice==actual.voice && c.digest==actual.digest;
}

bool Outbox::mark_attempt(const Claim& c) {
  if (!matches(c)) return false;
  if (!attempted_) attempted_=sd_.publish(file(first_,'Q').c_str(),file(first_,'A').c_str());
  if (attempted_) watermark_=std::max(watermark_,first_);
  return attempted_;
}

bool Outbox::retire(const Claim& c) {
  if (!matches(c) || !ready() || !sd_.remove_file(file(first_,attempted_?'A':'Q').c_str())) return false;
  return inventory();
}

bool Outbox::read(const Claim& c, uint32_t offset, uint8_t* data, size_t n) {
  if (!offset) {
    stop_read();
    if (!open(first_,attempted_?'A':'Q')) return false;
  }
  if (!ready() || !reading_ || offset!=total_ || recording_id()!=c.id || c.route!=route_.token ||
      offset>c.size || n>c.size-offset) { stop_read(); return false; }
  while (n) {
    if (cursor_==buffered_) {
      int got=next_block();
      if (got<=0) { stop_read(); return false; }
      buffered_=got; cursor_=0;
    }
    size_t take=std::min(n,buffered_-cursor_);
    memcpy(data,plain_+cursor_,take);
    cursor_+=take; total_+=take; data+=take; n-=take;
  }
  if (total_!=c.size) return true;
  bool ok=cursor_==buffered_ && next_block()==0;
  stop_read();
  return ok;
}
}  // namespace hg
