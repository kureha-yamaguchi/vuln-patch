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
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 32 || size > 65536)
    return 0;

  // Preserve the seed's headers and split-volume layout. Replace only the
  // signature/version in the exploratory copy; the anchor below receives
  // the original (data, size) without translation.
  static const uint8_t rar5_signature[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  std::vector<uint8_t> variant(rar5_signature,
                               rar5_signature + sizeof(rar5_signature));
  variant.insert(variant.end(), data + sizeof(rar5_signature), data + size);

  // Let the trailing fuzz bytes supply an unrestricted field value, its
  // following data, and the bits after it. Sweep their insertion point
  // through the late compressed stream, including positions near its end.
  const size_t stream_begin = size > 80 ? size - 72 : 8;
  const size_t positions = size - stream_begin - 2;
  const size_t position =
      stream_begin + static_cast<size_t>(data[size - 4]) % positions;
  variant[position] = data[size - 3];
  variant[position + 1] = data[size - 2];
  variant[position + 2] = data[size - 1];

  // First explore filter-definition decoding through the data API, with
  // only the RAR5 format enabled.
  {
    struct archive *a = archive_read_new();
    if (a != nullptr) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);
      if (archive_read_open_memory(a, variant.data(), variant.size()) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> output(4096);
        struct archive_entry *entry;
        for (unsigned headers = 0; headers < 4; ++headers) {
          int ret = archive_read_next_header(a, &entry);
          if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
            break;
          if (ret == ARCHIVE_RETRY)
            continue;
          for (unsigned reads = 0; reads < 64; ++reads) {
            if (archive_read_data(a, output.data(), output.size()) <= 0)
              break;
          }
        }
      }
      archive_read_free(a);
    }
  }

  // Exercise the same candidate through the format's data-skip route
  // before replaying the unchanged seed.
  {
    struct archive *a = archive_read_new();
    if (a != nullptr) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);
      if (archive_read_open_memory(a, variant.data(), variant.size()) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        if (archive_read_next_header(a, &entry) == ARCHIVE_OK)
          archive_read_data_skip(a);
      }
      archive_read_free(a);
    }
  }

  // Keep the reference harness's bytes-to-API mapping for the recorded PoC.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096);
  struct archive_entry *entry;
  for (unsigned headers = 0; headers < 8; ++headers) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    la_ssize_t read_result = 0;
    for (unsigned reads = 0; reads < 128; ++reads) {
      read_result = archive_read_data(a, output.data(), output.size());
      if (read_result <= 0)
        break;
    }
    if (read_result == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}