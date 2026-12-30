#pragma once

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>

namespace hg {

// A DMA read can straddle a stop and a fresh G0 capture. Keep the route and
// generation in one word, checked before forwarding or accumulating a block.
class MicRoute {
 public:
  uint32_t start(bool meter) {
    const uint32_t ticket = (current_.load() & ~3u) + 4u + (meter ? 2u : 1u);
    current_.store(ticket);
    return ticket;
  }
  void stop() { current_.fetch_and(~3u); }
  uint32_t ticket() const { return current_.load(); }
  bool voice(uint32_t t) const { return (t & 1u) && ticket() == t; }
  bool meter(uint32_t t) const { return (t & 2u) && ticket() == t; }

 private:
  std::atomic<uint32_t> current_{0};
};

// Fixed 250 ms at 16 kHz. Only moments and extrema survive a DMA block.
class LevelWindow {
 public:
  void add(const int16_t* samples, size_t n) {
    n = std::min(n, kSamples - count_);
    count_ += n;
    for (size_t i = 0; i < n; ++i) {
      const int32_t x = samples[i];
      sum_ += x;
      squares_ += x * x;
      lo_ = std::min(lo_, x);
      hi_ = std::max(hi_, x);
    }
  }
  bool full() const { return count_ == kSamples; }
  int rms() const {
    // Compute variance before conversion to floating point. Even a full
    // window of -32768 fits in 64 bits after multiplication by kSamples.
    const int64_t variance = squares_ * int64_t(kSamples) - sum_ * sum_;
    return db(std::sqrt(static_cast<float>(variance)) / kSamples);
  }
  int peak() const {
    const float mean = float(sum_) / kSamples;
    return db(std::max(hi_ - mean, mean - lo_));
  }

 private:
  static constexpr size_t kSamples = 4000;
  static int db(float x) {
    if (x <= 0) return -96;
    return std::clamp(static_cast<int>(std::round(20.0f * std::log10(x / 32768.0f))), -96, 0);
  }
  size_t count_ = 0;
  int64_t sum_ = 0, squares_ = 0;
  int32_t lo_ = 32767, hi_ = -32768;
};
}  // namespace hg
