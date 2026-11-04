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

static void drain_archive(const uint8_t *data, size_t size, bool rar5_only) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  if (rar5_only) {
    archive_read_support_filter_none(a);
    archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR_V5);
  } else {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
  }

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096, 0);
  struct archive_entry *entry;
  for (unsigned headers = 0; headers < 16; ++headers) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    la_ssize_t r = 0;
    unsigned reads = 0;
    while (reads++ < 1024 &&
           (r = archive_read_data(a, output.data(), output.size())) > 0) {
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16 || size > (1u << 20))
    return 0;

  // Preserve the fuzzed headers and their checksums. Change only a selected
  // three-byte window near the end of the RAR5 container, where split-block
  // bitstreams and their trailing filter fields can occur.
  static const uint8_t rar5_signature[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
  };
  std::vector<uint8_t> variant(rar5_signature,
                               rar5_signature + sizeof(rar5_signature));
  variant.insert(variant.end(), data + 8, data + size);

  const size_t begin = size > 104 ? size - 96 : 8;
  const size_t positions = size - begin - 2;
  const size_t pos = begin + static_cast<size_t>(data[size - 4]) % positions;
  variant[pos] = data[size - 3];
  variant[pos + 1] = data[size - 2];
  variant[pos + 2] = data[size - 1];

  // Exercise the targeted bitstream before replaying the unmodified seed.
  drain_archive(variant.data(), variant.size(), true);
  drain_archive(data, size, true);

  // Retain the reference harness's exact bytes-to-reader mapping as an anchor.
  drain_archive(data, size, false);
  return 0;
}