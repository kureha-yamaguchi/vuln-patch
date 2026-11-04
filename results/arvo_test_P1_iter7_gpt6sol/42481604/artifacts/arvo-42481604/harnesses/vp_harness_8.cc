#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include "archive_entry.h"
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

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
  if (size == 0 || size > (1u << 20))
    return 0;

  static char directory[] = "/tmp/libarchive-rar5-XXXXXX";
  static const bool directory_ready = mkdtemp(directory) != nullptr;
  if (!directory_ready)
    return 0;

  char output[sizeof(directory) + sizeof("/output")];
  std::snprintf(output, sizeof(output), "%s/output", directory);
  unlink(output);

  struct archive *reader = archive_read_new();
  if (reader == nullptr)
    return 0;
  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  Buffer buffer = {data, size};
  if (archive_read_open(reader, &buffer, nullptr, reader_callback, nullptr)
      == ARCHIVE_OK) {
    struct archive *disk = archive_write_disk_new();
    if (disk != nullptr) {
      archive_write_disk_set_options(disk, 0);

      struct archive_entry *entry;
      for (unsigned i = 0; i < 8; ++i) {
        int ret = archive_read_next_header(reader, &entry);
        if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
          break;
        if (ret == ARCHIVE_RETRY)
          continue;
        if (ret != ARCHIVE_OK && ret != ARCHIVE_WARN)
          break;

        // The archive controls data, never the destination or its file type.
        archive_entry_set_pathname(entry, output);
        archive_entry_set_hardlink(entry, nullptr);
        archive_entry_set_symlink(entry, nullptr);
        archive_entry_set_filetype(entry, AE_IFREG);

        // Unlike archive_read_data, this drains through copy_data.
        ret = archive_read_extract2(reader, entry, disk);
        unlink(output);
        if (ret == ARCHIVE_FATAL)
          break;
      }
      archive_write_free(disk);
    }
  }

  archive_read_free(reader);
  unlink(output);
  return 0;
}