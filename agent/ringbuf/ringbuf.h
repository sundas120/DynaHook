#pragma once
#include <atomic>
#include <cstddef>
#include <string>
#include <vector>
// Bounded ring buffer with drop counter: logging must never crash or
// block the target app (section 3.2).
class RingBuf {
 public:
  explicit RingBuf(size_t cap = 4096) : cap_(cap), buf_(cap) {}
  bool push(std::string msg) {
    size_t h = head_.load(std::memory_order_relaxed);
    if (h - tail_.load(std::memory_order_relaxed) >= cap_) {
      dropped_.fetch_add(1); return false;
    }
    buf_[h % cap_] = std::move(msg);
    head_.store(h + 1, std::memory_order_release);
    return true;
  }
  bool pop(std::string* out) {
    size_t t = tail_.load(std::memory_order_relaxed);
    if (t >= head_.load(std::memory_order_acquire)) return false;
    *out = buf_[t % cap_]; tail_.store(t + 1, std::memory_order_release);
    return true;
  }
  uint64_t dropped() const { return dropped_.load(); }
 private:
  size_t cap_; std::vector<std::string> buf_;
  std::atomic<size_t> head_{0}, tail_{0};
  std::atomic<uint64_t> dropped_{0};
};
