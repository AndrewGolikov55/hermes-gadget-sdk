// Cardputer K132-V11. SPI3 belongs to the socket, separate from SDMMC logging.
#include "port_files.hpp"
#include "port_outbox.hpp"
#include "driver/sdspi_host.h"
#include "driver/spi_master.h"
#include "esp_private/sdmmc_common.h"
#include "esp_vfs_fat.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <cstring>

#if CONFIG_HG_FILES
#include "hg/files.hpp"
#include "hg/crypto.hpp"
#include "nvs.h"
#include <limits>
#include <sys/types.h>
#if !CONFIG_FATFS_API_ENCODING_UTF_8 || CONFIG_FATFS_LFN_NONE
#error Card files need UTF-8 long file names
#endif
#endif

namespace hgp {
namespace {
constexpr char kRoot[] = "/outbox";
constexpr auto kBus = SPI3_HOST;
CardUsers users;
sdmmc_card_t* card = nullptr;
bool attached = false;
bool stale = false;
#if CONFIG_HG_FILES
bool files_mounted = false;
#endif

SemaphoreHandle_t bus_mutex() {
  static StaticSemaphore_t storage;
  static auto mutex = xSemaphoreCreateMutexStatic(&storage);
  return mutex;
}

bool live() {
  if (!card || stale) return false;
  sdmmc_cid_t cid{};
  const auto& old = card->cid;
  if (sdmmc_send_cmd_send_cid(card, &cid) == ESP_OK &&
      cid.serial == old.serial && cid.mfg_id == old.mfg_id &&
      cid.oem_id == old.oem_id && cid.date == old.date &&
      cid.revision == old.revision && !memcmp(cid.name, old.name, sizeof cid.name)) return true;
  // Closing a dirty FIL normally flushes its cache. Prevent even this write
  // once the media check fails, until the VFS is torn down and remounted.
  stale = true;
  card->host.do_transaction = [](int, sdmmc_command_t*) -> esp_err_t { return ESP_FAIL; };
  return false;
}

bool detach() {
  if (!card) return true;
  if (users.open()) return false;
  // IDF frees card before unregistering the VFS, including on a VFS error.
  const bool ok = esp_vfs_fat_sdcard_unmount(kRoot, card) == ESP_OK;
  attached = false;
  card = nullptr;
  return spi_bus_free(kBus) == ESP_OK && ok;
}

bool mount() {
  if (live()) return true;
  if (!detach()) return false;
  auto pins = cardputer_outbox_pins();
  spi_bus_config_t bus{};
  bus.mosi_io_num = pins.mosi;
  bus.miso_io_num = pins.miso;
  bus.sclk_io_num = pins.clk;
  bus.quadwp_io_num = bus.quadhd_io_num = -1;
  if (spi_bus_initialize(kBus, &bus, SPI_DMA_CH_AUTO) != ESP_OK) return false;
  sdmmc_host_t host = SDSPI_HOST_DEFAULT();
  host.slot = kBus;
  sdspi_device_config_t dev = SDSPI_DEVICE_CONFIG_DEFAULT();
  dev.host_id = kBus;
  dev.gpio_cs = static_cast<gpio_num_t>(pins.cs);
  esp_vfs_fat_sdmmc_mount_config_t cfg{};
  cfg.max_files = CardUsers::max_files;
  cfg.format_if_mount_failed = false;
  cfg.disk_status_check_enable = true;
  stale = false;
  if (esp_vfs_fat_sdspi_mount(kRoot, &host, &dev, &cfg, &card) == ESP_OK) return live();
  card = nullptr;
  spi_bus_free(kBus);
  return false;
}
}  // namespace

CardGuard::CardGuard() { xSemaphoreTake(bus_mutex(), portMAX_DELAY); }
CardGuard::~CardGuard() { xSemaphoreGive(bus_mutex()); }
CardUsers& card_users() { return users; }
bool mount_outbox() {
  attached = mount();
  return attached;
}
uint32_t outbox_card() {
  if (!attached || !live()) return 0;
  return card->cid.serial ? static_cast<uint32_t>(card->cid.serial) : 1;
}
bool release_outbox() {
  attached = false;
#if CONFIG_HG_FILES
  if (files_mounted && !stale) return true;
#endif
  return detach();
}

#if CONFIG_HG_FILES
namespace {
constexpr size_t kJournalBytes = 4096;

class CardVolume final : public hg::FileVolume {
 public:
  const char* root() const override { return kRoot; }
  void lock() override { xSemaphoreTake(bus_mutex(), portMAX_DELAY); }
  void unlock() override { xSemaphoreGive(bus_mutex()); }
  bool busy(const std::string& path) override { return users.busy(path); }

  std::string identity() override {
    if (!mount()) return {};
    files_mounted = true;
    // The CID includes the serial number. Only send a fingerprint to the peer.
    const auto& cid = card->cid;
    const auto digest = hg::crypto::sha256(reinterpret_cast<const uint8_t*>(&cid), sizeof cid);
    return hg::crypto::hex(digest.data(), 16);
  }

  hg::json::Value capacity() override {
    auto value = hg::json::Value::object();
    uint64_t total = 0, free = 0;
    value.set("fs", "FAT").set("total", nullptr).set("free", nullptr);
    if (esp_vfs_fat_info(kRoot, &total, &free) == ESP_OK)
      value.set("total", std::to_string(total)).set("free", std::to_string(free));
    constexpr uint64_t max_size = std::numeric_limits<off_t>::max();
    value.set("max_file", std::to_string(max_size < UINT32_MAX ? max_size : UINT32_MAX));
    return value;
  }

  std::string journal() override {
    nvs_handle_t ns;
    auto rc = nvs_open("hgfiles", NVS_READONLY, &ns);
    if (rc == ESP_ERR_NVS_NOT_FOUND) return {};
    if (rc != ESP_OK) return "!";
    size_t len = 0;
    rc = nvs_get_blob(ns, "journal", nullptr, &len);
    std::string result;
    if (rc == ESP_OK && len && len <= kJournalBytes) {
      result.resize(len);
      if (nvs_get_blob(ns, "journal", result.data(), &len) != ESP_OK) result = "!";
    } else if (rc != ESP_ERR_NVS_NOT_FOUND) result = "!";
    nvs_close(ns);
    return result;
  }

  bool journal(const std::string& value) override {
    nvs_handle_t ns;
    if (value.size() > kJournalBytes || nvs_open("hgfiles", NVS_READWRITE, &ns) != ESP_OK) return false;
    auto rc = value.empty() ? nvs_erase_key(ns, "journal")
                            : nvs_set_blob(ns, "journal", value.data(), value.size());
    if (rc == ESP_OK) rc = nvs_commit(ns);
    nvs_close(ns);
    return rc == ESP_OK || (value.empty() && rc == ESP_ERR_NVS_NOT_FOUND);
  }
};

// Single producer (App), single consumer. Only the worker touches request
// and reply between notify and ready. Neither callback waits on the SD mutex.
class CardWorker final : public hg::FileWorker {
  CardVolume volume_;
  hg::Files files_{volume_};
  TaskHandle_t task_ = nullptr;
  bool active_ = false;
  std::atomic<bool> ready_{false};
  hg::FileRequest request_;
  hg::FileReply reply_;

  void loop() {
    for (;;) {
      ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
      while (files_.paused && !files_.cancelled) vTaskDelay(1);
      if (files_.cancelled) reply_.error = "cancelled";
      else reply_ = files_.run(request_);
      request_ = {};
      ready_.store(true);
    }
  }

 public:
  bool submit(hg::FileRequest&& request) override {
    if (active_) return false;
    if (!task_ && xTaskCreate([](void* ctx) { static_cast<CardWorker*>(ctx)->loop(); },
                             "hgfiles", 12288, this, 2, &task_) != pdPASS) return false;
    files_.cancelled = false;
    request_ = std::move(request);
    active_ = true;
    xTaskNotifyGive(task_);
    return true;
  }
  bool poll(hg::FileReply& reply) override {
    if (!ready_.exchange(false)) return false;
    reply = std::move(reply_);
    reply_ = {};
    active_ = false;
    return true;
  }
  bool needs_recovery() override {
    // Query the private NVS record, without touching the SPI bus.
    const auto log = volume_.journal();
    hg::json::Value v;
    if (log.empty()) return false;
    if (!hg::json::parse(log, v)) return true;
    const auto& stage = v["stage"].as_string();
    return stage == "publish" || stage == "copying" || v["partial"].is_string() || v["retained"].as_bool();
  }
  void cancel() override { files_.cancelled = true; }
  void pause(bool paused) override { files_.paused = paused; }
};
}  // namespace

hg::FileWorker* card_files() {
  static CardWorker worker;
  return &worker;
}
#endif
}  // namespace hgp
