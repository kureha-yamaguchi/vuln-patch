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
  Buffer *buffer = static_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct archive *reader = archive_read_new();
  if (reader == nullptr)
    return 0;

  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  // Preserve the reference harness's raw bytes-to-reader mapping.
  Buffer input = {data, size};
  if (archive_read_open(reader, &input, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(reader);
    return 0;
  }

  // Extraction into memory exercises archive_read_extract2's copy_data path
  // without linking the disk writer or writing archive-controlled paths.
  std::vector<uint8_t> output(128 * 1024);
  for (unsigned attempts = 0; attempts < 32; ++attempts) {
    struct archive_entry *entry = nullptr;
    int result = archive_read_next_header(reader, &entry);
    if (result == ARCHIVE_EOF || result == ARCHIVE_FATAL)
      break;
    if (result == ARCHIVE_RETRY)
      continue;
    if (entry == nullptr)
      break;

    struct archive *writer = archive_write_new();
    if (writer == nullptr)
      break;

    size_t used = 0;
    if (archive_write_add_filter_none(writer) == ARCHIVE_OK &&
        archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK &&
        archive_write_open_memory(writer, output.data(), output.size(),
                                  &used) == ARCHIVE_OK) {
      result = archive_read_extract2(reader, entry, writer);
    } else {
      result = ARCHIVE_FATAL;
    }

    archive_write_free(writer);
    if (result == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(reader);
  return 0;
}