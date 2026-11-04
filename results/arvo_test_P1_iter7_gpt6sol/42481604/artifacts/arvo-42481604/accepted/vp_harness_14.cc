#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

static void drain_archive(struct archive *a) {
  uint8_t output[4096];
  struct archive_entry *entry;

  for (unsigned header = 0; header < 4; ++header) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL) break;
    if (ret == ARCHIVE_RETRY) continue;

    for (unsigned read = 0; read < 64; ++read) {
      la_ssize_t n = archive_read_data(a, output, sizeof(output));
      if (n <= 0) {
        if (n == ARCHIVE_FATAL) return;
        break;
      }
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 80 || size > 16384) return 0;

  // Retain the seed's RAR5 framing and Huffman-table material. Expose a
  // position in the later block bytes and its replacement bytes independently;
  // the unmodified input below also leaves block lengths and final bits fully
  // fuzzable.
  static const uint8_t prefix[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00,
      0x8d, 0xef, 0x02, 0xd2, 0x00, 0x02, 0xc7, 0x20};
  std::vector<uint8_t> specimen(data, data + size);
  for (size_t i = 0; i < sizeof(prefix); ++i) specimen[i] = prefix[i];

  const size_t position =
      64 + ((static_cast<size_t>(data[8]) << 8) | data[9]) % (size - 64);
  specimen[position] = data[10];
  if (position + 1 < size) specimen[position + 1] = data[11];

  // Exercise the altered compressed stream through a separate public opening
  // route before replaying the original bytes.
  {
    struct archive *a = archive_read_new();
    if (a != nullptr) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      Buffer buffer = {specimen.data(), specimen.size()};
      if (archive_read_open2(a, &buffer, nullptr, reader_callback, nullptr,
                             nullptr) == ARCHIVE_OK)
        drain_archive(a);
      archive_read_free(a);
    }
  }

  {
    struct archive *a = archive_read_new();
    if (a != nullptr) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      if (archive_read_open_memory(a, specimen.data(), specimen.size()) ==
          ARCHIVE_OK)
        drain_archive(a);
      archive_read_free(a);
    }
  }

  // Preserve the reference harness's exact bytes-to-API mapping for the PoC.
  {
    struct archive *a = archive_read_new();
    if (a != nullptr) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
          ARCHIVE_OK)
        drain_archive(a);
      archive_read_free(a);
    }
  }
  return 0;
}