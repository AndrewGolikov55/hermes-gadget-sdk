#include "hg/outbox.hpp"
#include <algorithm>
#include <cstring>

namespace hg {
namespace {
// L records end in an authenticated, odd-sized footer (PCM is always even).
constexpr uint32_t kFooter=37, kOverhead=32, kMaxLong=2000000000;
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
  first_=draft_=pending_=count_=0;
  last_=watermark_;
  attempted_=false;
  char name[OutboxStore::kName];
  for (;;) {
    auto step=sd_.next(name);
    if (step==OutboxStore::Next::End) return true;
    if (step==OutboxStore::Next::Error) return false;
    if (strlen(name)!=18 || name[16]!='.' || !strchr("TDAQR",name[17])) continue;
    uint64_t seq=0;
    for (int i=0;i<16;++i) {
      const char* digits="0123456789ABCDEF";
      const char* p=strchr(digits,name[i]);
      if (!p) { seq=0; break; }
      seq=seq*16+static_cast<unsigned>(p-digits);
    }
    if (!seq) continue;
    last_=std::max(last_,seq);
    if (name[17]=='R') {
      if (pending_) return false;
      pending_=seq;
    }
    if (name[17]=='D') draft_=std::max(draft_,seq);
    if (name[17]!='Q' && name[17]!='A') continue;
    if (seq==first_ || count_==UINT32_MAX) return false;
    ++count_;
    if (!first_ || first_>seq) { first_=seq; attempted_=name[17]=='A'; }
  }
}

bool Outbox::recover(const Route& r, uint64_t watermark) {
  pending_=recovered_=0;
  scanning_=scanned_=false;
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
  if (pending_) {
    // FAT rename may publish a second directory entry before retiring the
    // first. Never truncate or unlink potentially shared clusters.
    if (!sd_.scan()) return false;
    char entry[OutboxStore::kName];
    const auto name=file(pending_,'R');
    for (;;) {
      auto step=sd_.next(entry);
      if (step==OutboxStore::Next::End) break;
      if (step==OutboxStore::Next::Error ||
          (strlen(entry)==18 && !strncmp(name.c_str(),entry,17) && entry[17]!='R')) return false;
    }
  }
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
  if (pending_) {
    if (pending_<=watermark_ || pending_!=last_ || !open(pending_,'R') || !sd_.length(length_)) {
      stop_read(); return false;
    }
    valid_=sizeof(Header);
    pcm_=crypto::Sha256{};
    scanning_=true;
  }
  return true;
}

bool Outbox::begin(char kind, bool promote) {
  if (writing_ || pending_ || !ready() || last_==UINT64_MAX) return false;
  stop_read();
  record_=Header{};
  record_.seq=++last_;
  record_.parent=kind=='L' || kind=='V' || !promote?0:draft_;
  record_.binding=binding_; record_.card=card_; record_.kind=kind;
  auto temp=file(last_,'T');
  if (!sd_.random(record_.id,16) || !sd_.open_file(temp.c_str(),true)) return false;
  index_=total_=0;
  if (!sd_.write(&record_,sizeof record_)) {
    sd_.close_file();
    return false;
  }
  if (kind=='L') {
    auto path=file(last_,'R');
    if (!sd_.close_file() || !ready() || !sd_.publish(temp.c_str(),path.c_str()) ||
        !ready() || !sd_.resume(path.c_str(),sizeof record_)) return false;
  }
  writing_=true;
  return true;
}

bool Outbox::block(const uint8_t* data, size_t n) {
  uint8_t nonce[OutboxStore::kNonce];
  Aad aad{record_,index_++,static_cast<uint32_t>(n)};
  return sd_.random(nonce,sizeof nonce) &&
         sd_.crypt(true,nonce,reinterpret_cast<const uint8_t*>(&aad),sizeof aad,data,n,sealed_,sizeof sealed_) &&
         sd_.write(&aad.bytes,sizeof aad.bytes) && sd_.write(nonce,sizeof nonce) &&
         sd_.write(sealed_,n+OutboxStore::kTag);
}

bool Outbox::begin_voice(bool toggle) {
  if (!toggle) return begin('V');
  if (pending_ || !sd_.reserve() || !begin('L')) return false;
  pcm_=crypto::Sha256{};
  return true;
}

bool Outbox::append(const uint8_t* data, size_t n) {
  const bool toggle=record_.kind=='L';
  const bool sync=toggle && (total_+n)/160000!=total_/160000;
  if (!writing_ || !n || n>kBlock || !ready() || total_+n>(toggle?kMaxLong:kMaxVoice) ||
      ((toggle || record_.kind=='V') && n%2) || !block(data,n) ||
      (sync && (!sd_.sync_file() || !sd_.reserve()))) {
    if (toggle) interrupt(); else cancel();
    return false;
  }
  if (toggle) pcm_.update(data,n);
  total_+=n;
  return true;
}

void Outbox::interrupt() {
  if (!writing_) return;
  writing_=false;
  sd_.close_file();
  pending_=last_;
}

bool Outbox::close_toggle() {
  if (!total_) { cancel(); return false; }
  uint8_t tail[kFooter]={1};
  memcpy(tail+1,&total_,4);
  auto digest=pcm_.finish();
  memcpy(tail+5,digest.data(),32);
  index_=UINT32_MAX;
  bool ok=ready() && block(tail,sizeof tail);
  writing_=false;
  pending_=last_;
  ok=sd_.close_file() && ok;
  if (!ok || !ready() || !sd_.publish(file(last_,'R').c_str(),file(last_,'Q').c_str())) return false;
  pending_=recovered_=0;
  scanned_=false;
  if (!first_) first_=last_;
  ++count_;
  return true;
}

bool Outbox::footer(Claim* c) {
  index_=UINT32_MAX;
  if (next_block()!=int(kFooter) || plain_[0]!=1 || !sd_.eof()) return false;
  uint32_t n;
  memcpy(&n,plain_+1,4);
  if (!n || n>kMaxLong || n%2) return false;
  if (c) *c={recording_id(),route_.token,crypto::hex(plain_+5,32),n,true,false,true};
  return true;
}

// Keep the event loop responsive while validating an interrupted recording.
bool Outbox::scan_step() {
  if (!scanning_) return false;
  for (int blocks=0;blocks<8;++blocks) {
    uint32_t n=0;
    if (!ready() || length_<valid_) break;
    uint32_t left=length_-valid_;
    if (left>=4) {
      if (!sd_.read(&n,4) || !n || n>kBlock || (n%2 && n!=kFooter)) break;
      if (left>=kOverhead+n) {
        if (!sd_.seek(valid_)) break;
        if (n==kFooter) {
          Claim tail;
          auto hash=pcm_;
          auto digest=hash.finish();
          if (!footer(&tail) || tail.size!=recovered_ ||
              tail.digest!=crypto::hex(digest.data(),digest.size())) break;
        } else {
          if (next_block()!=int(n) || recovered_+n>kMaxLong) break;
          pcm_.update(plain_,n);
          recovered_+=n;
          valid_+=kOverhead+n;
          if (blocks==7) return true;
          continue;
        }
      }
    }
    scanned_=true;
    break;
  }
  stop_read();
  scanning_=false;
  return scanned_;
}

bool Outbox::resolve(bool send) {
  if (!scanned_ || !pending_ || !ready()) return false;
  auto name=file(pending_,'R');
  const auto id=recording_id();
  if (!open(pending_,'R')) return false;
  uint32_t bytes;
  bool same=sd_.length(bytes) && bytes==length_ && recording_id()==id;
  stop_read();
  if (!same || !ready()) return false;
  if (!send) {
    if (!sd_.remove_file(name.c_str())) return false;
    pending_=recovered_=0;
    scanned_=false;
    return true;
  }
  if (!recovered_ || !sd_.resume(name.c_str(),valid_)) return false;
  writing_=true;
  total_=recovered_;
  return close_toggle();
}

void Outbox::cancel() {
  if (!writing_) return;
  writing_=false;
  sd_.close_file();
  if (record_.kind=='L') {
    if (!ready() || !sd_.remove_file(file(last_,'R').c_str())) pending_=last_;
  } else if (ready()) sd_.remove_file(file(last_,'T').c_str());
}

bool Outbox::finish() {
  if (!writing_) return false;
  if (record_.kind=='L') return close_toggle();
  if ((!total_ && record_.kind!='D') || !ready() || !block(plain_,0)) { cancel(); return false; }
  writing_=false;
  bool draft=record_.kind=='D';
  auto temp=file(last_,record_.kind=='L'?'R':'T'), final=file(last_,draft?'D':'Q');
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
      (ext=='D'?record_.kind=='D':ext=='R'?record_.kind=='L':
          (record_.kind=='X' || record_.kind=='V' || record_.kind=='L'))) return true;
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
  if (record_.kind=='L') {
    uint32_t bytes;
    bool ok=sd_.length(bytes) && bytes>=sizeof(Header)+kOverhead+kFooter &&
            sd_.seek(bytes-kOverhead-kFooter) && footer(c);
    if (ok && c) c->attempted=ext=='A';
    stop_read();
    return ok;
  }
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
  return first_ && !pending_ && !writing_ && verify(first_,attempted_?'A':'Q',&c);
}

bool Outbox::matches(const Claim& c) {
  Claim actual;
  return head(actual) && c.id==actual.id && c.route==actual.route && c.size==actual.size &&
         c.toggle==actual.toggle && c.voice==actual.voice && c.digest==actual.digest;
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
    if (c.toggle) pcm_=crypto::Sha256{};
    if (!open(first_,attempted_?'A':'Q')) return false;
  }
  if (!ready() || !reading_ || offset!=total_ || recording_id()!=c.id || c.route!=route_.token ||
      offset>c.size || n>c.size-offset) { stop_read(); return false; }
  auto* start=data;
  size_t bytes=n;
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
  if (c.toggle) pcm_.update(start,bytes);
  if (total_!=c.size) return true;
  bool ok=cursor_==buffered_;
  if (c.toggle) {
    Claim tail;
    auto digest=pcm_.finish();
    ok=ok && footer(&tail) && tail.size==c.size && tail.digest==c.digest &&
       crypto::hex(digest.data(),digest.size())==c.digest;
  } else ok=ok && next_block()==0;
  stop_read();
  return ok;
}
}  // namespace hg
