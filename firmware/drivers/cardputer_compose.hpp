// Local text editor over the normal Gadget display. The portable App and
// protocol stay unchanged. Closing requests a full repaint of the core's UI.
#pragma once
#include <algorithm>
#include <iterator>
#include <string>
#include "hg/canvas.hpp"
#include "hg/hal.hpp"
#include "hg/keyboard_hint.hpp"
#include "cardputer_layouts.hpp"

namespace hg {
class CardputerCompose final : public Display {
 public:
  explicit CardputerCompose(Display& panel) : panel_(panel) {}
  DisplayInfo info() const override {
    auto info = panel_.info();
    info.compact_text = true;
    return info;
  }
  uint16_t* framebuffer() override { return panel_.framebuffer(); }
  int framebuffer_rows() const override { return panel_.framebuffer_rows(); }
  void set_frame_origin(int y) override {
    origin_ = y;
    panel_.set_frame_origin(y);
  }
  void set_backlight(uint8_t percent) override { panel_.set_backlight(percent); }
  /** Consume our restore request and the underlying panel's redraw request. */
  bool take_redraw_request() override {
    const bool dirty = repaint_;
    repaint_ = false;
    return panel_.take_redraw_request() || dirty;
  }
  /** Keep an active draft visible over core redraws of the specified rows. */
  void flush(uint16_t y0, uint16_t y1) override {
    if (active_) paint(y0, y1);
    panel_.flush(y0, y1);
  }
  void restore(std::string_view text) {
    if (active_ || text.empty()) return;
    draft_.assign(text.substr(0, font::prefix(text, kLimit)));
    count_ = font::length(draft_);
    active_ = !draft_.empty();
    refresh();
  }
  void notice(std::string_view value) {
    if (notice_ == value) return;
    notice_ = value;
    if (active_) refresh();
  }
  bool active() const { return active_; }
  bool covers_controls() const override { return active_; }
  std::string_view editor_draft() const override { return draft_; }
  void hide_editor() override { if (active_) { active_=false; suspended_=repaint_=true; } }
  bool suspended() const { return suspended_; }
  void resume_editor() {
    if (suspended_) { suspended_=false; active_=true; refresh(); }
  }
  const std::string& draft() const { return draft_; }
  static constexpr size_t kLimit = 256;
  void enable_layouts(Storage& storage) {
    storage_ = &storage;
    const auto saved = storage.get("kb_layout").value_or("");
    std::string_view id(saved);
    const bool english = id.substr(0, 3) == "en-";
    if (english) id.remove_prefix(3);
    for (size_t i = 1; i < std::size(keyboard::layouts); ++i) {
      if (id == keyboard::layouts[i].id) {
        extra_ = i;
        alternate_ = !english;
        break;
      }
    }
  }
  const char* extra_layout() const override {
    if (!storage_) return nullptr;
    return extra_ ? keyboard::layouts[extra_].name.data() : "";
  }
  std::string_view keyboard_layout() const override {
    return extra_ ? keyboard::layouts[alternate_ ? extra_ : 0].badge : std::string_view{};
  }
  void next_layout() override {
    select((extra_ + 1) % std::size(keyboard::layouts), true);
  }
  void toggle_layout() {
    if (extra_) select(extra_, !alternate_);
  }
  void append(char ch) {
    std::string_view key(&ch, 1);
    const auto& layout = keyboard::layouts[alternate_ ? extra_ : 0];
    if (alternate_ && ch != ' ') {
      key = keyboard::translate(layout, ch);
      if (key.empty()) return;
    }
    // Show a pending accent immediately. Space commits it literally.
    if (!accent_.empty()) {
      auto joined = keyboard::compose(accent_, key);
      accent_ = {};
      if (ch == ' ') return;
      if (!joined.empty()) {
        remove_last();
        key = joined;
      }
    }
    if (count_ == kLimit) return;
    if (layout.accents.find(key) != std::string_view::npos) accent_ = key;
    active_ = true;
    draft_.append(key);
    ++count_;
    refresh();
  }
  void backspace() {
    if (draft_.empty()) return;
    accent_ = {};
    remove_last();
    refresh();
  }
  /** Discard the draft and request a core repaint even if its model is unchanged. */
  void close() {
    active_ = false;
    suspended_=false;
    draft_.clear();
    notice_.clear();
    count_ = 0;
    accent_ = {};
    repaint_ = true;
  }
 private:
  void select(size_t index, bool alternate) {
    if (!storage_) return;
    // One NVS entry prevents a restored layout/active state mismatch.
    std::string value = alternate ? "" : "en-";
    value += index ? keyboard::layouts[index].id : "off";
    if (!storage_->set("kb_layout", value)) return;
    extra_ = index;
    alternate_ = index && alternate;
    accent_ = {};
    if (active_) refresh();
  }
  void remove_last() {
    size_t pos = draft_.size() - 1;
    while (pos && (static_cast<unsigned char>(draft_[pos]) & 0xc0) == 0x80) --pos;
    draft_.resize(pos);
    --count_;
  }
  Storage* storage_ = nullptr;
  size_t extra_ = 0, count_ = 0;
  bool alternate_ = false;
  std::string_view accent_;
  int origin_ = 0;
  void refresh() {
    const int height = info().height;
    const int step = framebuffer_rows() > 0 ? framebuffer_rows() : height;
    for (int y = 0; y < height; y += step) {
      set_frame_origin(y);
      const int end = std::min(height, y + step);
      paint(y, end);
      panel_.flush(y, end);
    }
  }
  /** Paint clipped editor rows, keeping the end of a wrapped draft in view. */
  void paint(int y0, int y1) {
    const auto d = info();
    Canvas c(framebuffer(), d.width, d.height, d.swap_bytes, 0, origin_, framebuffer_rows());
    c.set_clip_rows(y0, y1);
    using namespace theme;
    c.fill_rect(0, 0, d.width, d.height, kBg);
    c.fill_rect(0, 0, d.width, 15, kSurface);
    c.fill_rect(0, 14, d.width, 1, kBorder);
    c.text(5, 4 - font::kAsciiYOffset, "Message to Hermes", 1, kText);
    draw_keyboard_hint(c, d.width - 5, 7, keyboard_layout());
    // Seven rows hold all 256 characters, including repeated spaces.
    const int cols = (d.width - 10) / font::kCellWidth;
    std::string_view remaining(draft_);
    int y = 28;
    while (!remaining.empty()) {
      const size_t bytes = font::prefix(remaining, cols);
      if (!bytes) break;
      c.text(5, y, remaining.substr(0, bytes), 1, kText);
      remaining.remove_prefix(bytes);
      y += 12;
    }
    if (cols > 0) c.fill_rect(5 + count_ % cols * font::kCellWidth,
                               28 + count_ / cols * 12 + font::kAsciiYOffset, 1, 8, kAccent);
    c.fill_rect(0, d.height - 15, d.width, 15, kSurface);
    c.fill_rect(0, d.height - 15, d.width, 1, kBorder);
    c.text(5, d.height - 11 - font::kAsciiYOffset,
           notice_.empty() ? "Enter send   Fn+Esc discard" : notice_, 1, notice_.empty() ? kDim : kAccent);
    const auto counter = std::to_string(count_) + "/" + std::to_string(kLimit);
    c.text(d.width - 5 - Canvas::text_width(counter, 1), d.height - 11 - font::kAsciiYOffset,
           counter, 1, count_ == kLimit ? kAccent : kDim);
  }
  Display& panel_;
  std::string draft_, notice_;
  bool suspended_=false;
  bool active_ = false, repaint_ = false;
};
}  // namespace hg
