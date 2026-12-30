#pragma once
#include "hg/files.hpp"

namespace hg {
// No host paths accepted. Each simulator owns a distinct set of temporary
// cards. A zero card number simulates removal.
struct SimFiles : FileWorker {
  virtual void media(uint32_t card, unsigned delay_ms, bool fail_writes) = 0;
};
SimFiles* sim_files();  // owned by the caller
}  // namespace hg
