#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <cstdio>
#include <stdio.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Reuse a temporary regular file, but never reuse its contents.
  static FILE *output = std::tmpfile();
  if (output == nullptr)
    return 0;

  const int fd = fileno(output);
  if (fd < 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  // Force RAR5 selection rather than relying on format bidding. The archive
  // bytes, including its block-size and final-bit fields, remain unchanged.
  archive_read_set_format(a, ARCHIVE_FORMAT_RAR_V5);

  if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
    struct archive_entry *entry = nullptr;
    for (unsigned i = 0; i < 8; ++i) {
      const int header_result = archive_read_next_header(a, &entry);
      if (header_result == ARCHIVE_EOF || header_result == ARCHIVE_FATAL)
        break;
      if (header_result == ARCHIVE_RETRY)
        continue;

      if (ftruncate(fd, 0) != 0 || lseek(fd, 0, SEEK_SET) < 0)
        break;

      if (archive_read_data_into_fd(a, fd) == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}