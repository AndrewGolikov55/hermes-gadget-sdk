#include "check.hpp"
#include "cardputer_keys.hpp"
#include "cardputer_compose.hpp"
#include "hg/ui.hpp"

namespace {
/** Encode a physical 4x14 key position as a TCA8418 7x8 FIFO event.
 * Synthetic presses/releases exercise decoding without an I2C device; they
 * do not establish that the real keyboard wiring has been physically checked.
 */
uint8_t event(int row, int col, bool down = true) {
  return (col / 2 * 10 + row + (col % 2) * 4 + 1) | (down ? 0x80 : 0);
}
using Kind = hg::CardputerKeys::Kind;
struct Panel : hg::Display {
  std::vector<uint16_t> pixels = std::vector<uint16_t>(240 * 135);
  int flushes = 0;
  hg::DisplayInfo info() const override { return {240, 135, true, true}; }
  uint16_t* framebuffer() override { return pixels.data(); }
  void flush(uint16_t, uint16_t) override { ++flushes; }
};
}

TEST("Cardputer: FIFO press/release and Shift follow the printed keyboard") {
  hg::CardputerKeys keys;
  CHECK_EQ(keys.feed(event(1, 1)).text, 'q');
  CHECK_EQ(keys.feed(event(1, 1)).kind, Kind::None);
  CHECK_EQ(keys.feed(event(1, 1, false)).kind, Kind::None);
  keys.feed(event(2, 1));  // Shift
  CHECK_EQ(keys.feed(event(1, 1)).text, 'Q');
  keys.feed(event(1, 1, false));
  CHECK_EQ(keys.feed(event(0, 2)).text, '@');
  keys.feed(event(2, 1, false));
  CHECK_EQ(keys.feed(event(3, 13)).text, ' ');
}

TEST("Cardputer: Fn navigation does not become text, reset clears lost modifiers") {
  hg::CardputerKeys keys;
  keys.feed(event(2, 0));
  CHECK_EQ(keys.feed(event(2, 11)).kind, Kind::Up);
  CHECK_EQ(keys.feed(event(3, 11)).kind, Kind::Down);
  CHECK_EQ(keys.feed(event(0, 0)).kind, Kind::Cancel);
  CHECK_EQ(keys.feed(event(2, 13)).kind, Kind::Settings);
  CHECK_EQ(keys.feed(event(1, 2)).kind, Kind::None);
  keys.reset();
  CHECK_EQ(keys.feed(event(1, 2)).text, 'w');
  CHECK_EQ(keys.feed(0).kind, Kind::None);
  CHECK_EQ(keys.feed(0xff).kind, Kind::None);
  CHECK_EQ(keys.feed(0x89).kind, Kind::None);  // unwired scan column 8
}

TEST("Cardputer: every printed character survives its own press and release") {
  hg::CardputerKeys keys;
  int characters = 0;
  for (int row = 0; row < 4; ++row) for (int col = 0; col < 14; ++col) {
    const auto key = keys.feed(event(row, col));
    if (key.kind == Kind::Character) ++characters;
    keys.feed(event(row, col, false));
  }
  CHECK_EQ(characters, 48);  // 56 minus five modifiers, Tab, Enter, Backspace
}

TEST("Cardputer: composing survives core redraw and closing restores the UI") {
  Panel panel;
  hg::CardputerCompose compose(panel);
  hg::Ui ui(compose);
  hg::UiModel model;
  model.screen = hg::Screen::Ready;
  model.title = "Cardputer";
  model.body = "Ready";
  ui.render(model);
  const auto ready = panel.pixels;
  compose.append('h'); compose.append('i');
  CHECK_EQ(compose.draft(), "hi");
  const auto editor = panel.pixels;
  ui.invalidate();
  ui.render(model);
  CHECK(panel.pixels == editor);
  compose.backspace();
  CHECK_EQ(compose.draft(), "h");
  for (int i = 0; i < 300; ++i) compose.append('x');
  CHECK_EQ(compose.draft().size(), hg::CardputerCompose::kLimit);
  compose.close();
  ui.render(model);  // no model change: proxy must still force repaint
  CHECK(panel.pixels == ready);
  CHECK(!compose.active());
  CHECK(compose.draft().empty());
}

#include "cardputer_v11.hpp"
static_assert(hg::v11_index(0, 0) == 43);
static_assert(hg::v11_index(7, 6) == 12);

TEST("Cardputer v1.1: 8 scans by 7 inputs cover each printed position once") {
  uint64_t seen = 0;
  for (int row = 0; row < 8; ++row) {
    for (int col = 0; col < 7; ++col) {
      const int pos = hg::v11_index(row, col);
      static constexpr int expected[8][7] = {
          {43,45,47,49,51,53,55}, {29,31,33,35,37,39,41}, {15,17,19,21,23,25,27}, {1,3,5,7,9,11,13},
          {42,44,46,48,50,52,54}, {28,30,32,34,36,38,40}, {14,16,18,20,22,24,26}, {0,2,4,6,8,10,12}};
      CHECK_EQ(pos, expected[row][col]);
      seen |= uint64_t{1} << pos;
    }
  }
  CHECK_EQ(seen, (uint64_t{1} << 56) - 1);
}
TEST("Cardputer v1.1: debounce, Fn before Esc, no repeat, recover after release") {
  hg::MatrixV11 matrix;
  hg::CardputerKeys keys;
  std::vector<hg::CardputerKeys::Key> out;
  auto scan = [&](uint64_t mask) {
    matrix.update(mask, [&](int pos, bool down) {
      auto k = keys.physical(pos, down);
      if (k.kind != Kind::None) out.push_back(k);
    });
  };
  constexpr uint64_t fn = 1ULL << 28, shift = 1ULL << 29;
  scan(1); scan(0); scan(fn | 1);
  CHECK(out.empty());
  scan(fn | 1); scan(fn | 1); scan(1); scan(1);
  CHECK_EQ(out.size(), size_t(1));
  CHECK_EQ(out.at(0).kind, Kind::Cancel);
  scan(0); scan(0); scan(1); scan(1);
  CHECK_EQ(out.at(1).text, '`');
  scan(shift | 2); scan(shift | 2);
  CHECK_EQ(out.at(2).text, '!');
  scan(0); scan(0); scan(1ULL << 14); scan(1ULL << 14);
  CHECK_EQ(out.at(3).kind, Kind::Settings);
}

TEST("Cardputer v1.1: shared clock excludes playback, handles abort and failed starts") {
  hg::AudioOwner bus;
  CHECK(bus.take(1));
  CHECK(!bus.take(2));
  bus.release(2);
  CHECK(!bus.take(2));
  bus.release(1);
  CHECK(bus.take(2));
  CHECK(!bus.take(1));
  bus.release(2);
  CHECK(!bus.enable(1, [] { return false; }));
  CHECK(bus.enable(1, [] { return true; }));
  bool called = false;
  CHECK(!bus.enable(2, [&] { called = true; return true; }));
  CHECK(!called);
  bus.release(1);
  CHECK(bus.take(2));
}

namespace {
struct LayoutStorage : hg::Storage {
  std::string saved;
  bool writable = true;
  std::optional<std::string> get(std::string_view key) override {
    CHECK_EQ(key, "kb_layout");
    return saved;
  }
  bool set(std::string_view key, std::string_view value) override {
    CHECK_EQ(key, "kb_layout");
    if (writable) saved = value;
    return writable;
  }
  void erase(std::string_view) override { CHECK(false); }
};
}

TEST("Cardputer v1.1: windowed draft editor matches full screen, including last short window") {
  struct Banded : Panel {
    int origin = 0;
    int framebuffer_rows() const override { return 32; }
    void set_frame_origin(int y) override { origin = y; }
    std::vector<uint16_t> screen = std::vector<uint16_t>(240 * 135);
    void flush(uint16_t a, uint16_t b) override {
      CHECK(a >= origin && b <= origin + 32);
      if (a >= origin && b <= origin + 32)
        std::copy(pixels.begin() + 240 * (a - origin), pixels.begin() + 240 * (b - origin),
                  screen.begin() + 240 * a);
    }
  } band;
  Panel full;
  hg::CardputerCompose a(full), b(band);
  CHECK_EQ(b.framebuffer_rows(), 32);
  for (char ch : std::string("Hello")) { a.append(ch); b.append(ch); }
  CHECK(full.pixels == band.screen);
  LayoutStorage storage;
  a.enable_layouts(storage);
  b.enable_layouts(storage);
  a.next_layout();
  b.next_layout();
  for (char ch : std::string(" Ghbdtn!  Ghbdtn!  Ghbdtn!  Ghbdtn!  Ghbdtn!")) {
    a.append(ch);
    b.append(ch);
  }
  CHECK(full.pixels == band.screen);
  a.close();
  b.close();
  hg::Ui left(a), right(b);
  hg::UiModel model;
  model.screen = hg::Screen::Ready;
  model.hero = true;
  model.hint = "hold G0 to talk";
  left.render(model);
  right.render(model);
  CHECK(full.pixels == band.screen);
  a.toggle_layout();
  b.toggle_layout();
  left.render(model);
  right.render(model);
  CHECK(full.pixels == band.screen);
}

TEST("Cardputer v1.1: Ctrl+Space toggles once, plain space and Fn still work") {
  hg::CardputerKeys keys;
  hg::MatrixV11 matrix;
  auto scan = [&](uint64_t mask) {
    Kind action = Kind::None;
    for (int i = 0; i < 3; ++i) matrix.update(mask, [&](int pos, bool down) {
      const auto k = keys.physical(pos, down);
      if (k.kind == Kind::None) return;
      CHECK_EQ(action, Kind::None);
      action = k.kind;
    });
    return action;
  };
  constexpr auto ctrl = 1ULL << 42, space = 1ULL << 55, fn = 1ULL << 28;
  CHECK_EQ(scan(ctrl | space), Kind::ToggleLayout);
  CHECK_EQ(scan(ctrl | space), Kind::None);
  CHECK_EQ(scan(ctrl), Kind::None);
  CHECK_EQ(scan(ctrl | space), Kind::ToggleLayout);
  CHECK_EQ(scan(0), Kind::None);
  CHECK_EQ(scan(fn | ctrl | space), Kind::None);
  CHECK_EQ(scan(0), Kind::None);
  CHECK_EQ(scan(space), Kind::Character);
}

TEST("Cardputer v1.1: Russian keyboard, mixed text, deletion and storage") {
  Panel panel;
  LayoutStorage storage;
  hg::CardputerCompose editor(panel);
  CHECK(editor.keyboard_layout().empty());
  editor.enable_layouts(storage);
  CHECK(editor.keyboard_layout().empty());
  editor.next_layout();
  CHECK(!editor.active());
  CHECK_EQ(editor.keyboard_layout(), "RU");
  for (char ch : std::string("`qwertyuiop[]asdfghjkl;'zxcvbnm,./~QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>? @#$^&|"))
    editor.append(ch);
  CHECK_EQ(editor.draft(), "ёйцукенгшщзхъфывапролджэячсмитьбю.ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ, \"№;:?/");
  editor.close();
  hg::CardputerCompose restored(panel);
  restored.enable_layouts(storage);
  CHECK_EQ(restored.keyboard_layout(), "RU");
  for (char ch : std::string("Ghbdtn#")) restored.append(ch);
  restored.backspace();
  restored.backspace();
  CHECK_EQ(restored.draft(), "Приве");
  restored.append('n');
  restored.toggle_layout();
  for (char ch : std::string(", Hermes!")) restored.append(ch);
  CHECK_EQ(restored.draft(), "Привет, Hermes!");
  CHECK_EQ(storage.saved, "en-ru");
  storage.writable = false;
  restored.toggle_layout();
  CHECK_EQ(restored.keyboard_layout(), "EN");
  CHECK_EQ(storage.saved, "en-ru");
}

TEST("Cardputer v1.1: 256 Cyrillic characters, no partial UTF-8") {
  Panel panel;
  LayoutStorage storage;
  hg::CardputerCompose editor(panel);
  editor.enable_layouts(storage);
  editor.next_layout();
  std::string expected;
  for (int i = 0; i < 256; ++i) { editor.append('z'); expected += "я"; }
  editor.append('a');
  CHECK_EQ(editor.draft(), expected);
  editor.backspace();
  editor.append('z');
  CHECK_EQ(editor.draft(), expected);
}

TEST("Cardputer v1.1: layout badge updates on Ready and while typing") {
  Panel panel;
  LayoutStorage storage;
  hg::CardputerCompose editor(panel);
  editor.enable_layouts(storage);
  editor.next_layout();
  editor.toggle_layout();
  hg::Ui ui(editor);
  hg::UiModel model;
  model.screen = hg::Screen::Ready;
  model.hint = "hold G0 to talk";
  ui.render(model);
  const auto en = panel.pixels;
  editor.toggle_layout();
  ui.render(model);
  const auto ru = panel.pixels;
  CHECK(en != ru);
  CHECK(std::equal(en.begin(), en.begin() + 116 * 240, ru.begin()));
  editor.append('z');
  const auto draft = panel.pixels;
  editor.toggle_layout();
  CHECK(!std::equal(draft.begin(), draft.begin() + 16 * 240, panel.pixels.begin()));
  CHECK_EQ(editor.draft(), "я");
  editor.close();
  ui.render(model);
  CHECK(en == panel.pixels);
}

TEST("Cardputer: every printed key in both layers has a visible glyph") {
  for (const auto& layout : hg::keyboard::layouts) {
    CHECK_EQ(hg::font::length(layout.plain), size_t(47));
    CHECK_EQ(hg::font::length(layout.shifted), size_t(47));
    for (auto layer : {layout.plain, layout.shifted}) {
      for (size_t i = 0; i < layer.size();) {
        const auto cp = hg::font::next(layer, i);
        CHECK(hg::font::drawable(cp));
        CHECK(cp == '?' || hg::font::glyph_rows(cp) != hg::font::glyph_rows('?'));
      }
    }
  }
}

TEST("Cardputer: extra layouts, accents, mixed languages and disabling") {
  Panel panel;
  LayoutStorage storage;
  storage.saved = "unknown";
  hg::CardputerCompose edit(panel);
  edit.enable_layouts(storage);
  edit.toggle_layout();
  CHECK(!edit.active());
  CHECK(edit.keyboard_layout().empty());
  CHECK_EQ(storage.saved, "unknown");
  auto type = [&](const char* keys) {
    for (char ch : std::string_view(keys)) edit.append(ch);
  };
  auto verify = [&](const char* badge, const char* keys, const char* text) {
    edit.next_layout();
    CHECK_EQ(edit.keyboard_layout(), badge);
    type(keys);
    CHECK_EQ(edit.draft(), text);
    edit.close();
  };
  verify("RU", "Ghbdtn?", "Привет,");
  verify("UA", "Vs[Q]}'\"\\|", "МіхЙїЇєЄґҐ");
  verify("DE", "Yz[];'-", "Zyü+öäß");
  verify("FR", "Qqzwm;2[e", "Aawz,méê");
  verify("ES", ";:'a\"u", "ñÑáü");
  verify("IT", "[{;'-", "èéòà'");
  verify("PT", ";:\\a]e", "çÇãé");
  type("] ");
  CHECK_EQ(edit.draft(), "´");
  edit.backspace();
  type("]");
  edit.toggle_layout();
  type("a");
  CHECK_EQ(edit.draft(), "´a");
  hg::CardputerCompose boot(panel);
  boot.enable_layouts(storage);
  CHECK_EQ(boot.keyboard_layout(), "EN");
  boot.toggle_layout();
  CHECK_EQ(boot.keyboard_layout(), "PT");
  edit.close();
  edit.next_layout();
  CHECK(edit.keyboard_layout().empty());
  type("qwerty");
  CHECK_EQ(edit.draft(), "qwerty");
}

TEST("Cardputer: keep the 240x135 reply capacity with or without the layout badge") {
  Panel panel;
  LayoutStorage storage;
  for (const auto& saved : {"off", "ru", "en-de"}) {
    storage.saved = saved;
    hg::CardputerCompose editor(panel);
    editor.enable_layouts(storage);
    hg::Ui ui(editor);
    hg::UiModel model;
    model.screen = hg::Screen::Ready;
    model.hint = "hold G0 to talk";
    model.body = std::string(38, 'W');
    const auto& l = ui.layout();
    CHECK_EQ(l.top_h, 11);
    CHECK_EQ(l.bottom_h, 11);
    CHECK_EQ(ui.body_cols(model), 38);
    CHECK_EQ(ui.body_rows(model), 9);
    ui.render(model);
    const auto first = panel.pixels;
    model.body += "Ж";
    ui.render(model);
    CHECK(first != panel.pixels);
    model.body_scale = 1;
    CHECK_EQ(ui.body_cols(model), 19);
    CHECK_EQ(ui.body_rows(model), 4);
  }
}

TEST("Cardputer: the 39th character starts a new line for wide Latin and Cyrillic glyphs") {
  for (auto glyph : {"W", "i", "Ж", "ё", "ї", "ñ"}) {
    std::string text;
    for (int i = 0; i < 38; ++i) text += glyph;
    CHECK_EQ(hg::Canvas::text_ui_width(text, hg::UiFont::Mono), 228);
    auto lines = hg::wrap_text_ui(text, 230, hg::UiFont::Mono);
    CHECK_EQ(lines.size(), size_t(1));
    CHECK_EQ(lines.at(0), text);
    lines = hg::wrap_text_ui(text + glyph, 230, hg::UiFont::Mono);
    CHECK_EQ(lines.size(), size_t(2));
    CHECK_EQ(lines.at(0), text);
    CHECK_EQ(lines.at(1), glyph);
  }
}

TEST("Cardputer: restore 256 mixed glyphs without sending or changing layout") {
  Panel panel;
  hg::CardputerCompose display(panel);
  std::string s;
  for(int i=0;i<128;i++) s+="Яa";
  display.restore(s);
  display.append('x');
  CHECK(display.active());
  CHECK_EQ(display.draft(),s);
  display.close();
  CHECK(!display.active());
}
