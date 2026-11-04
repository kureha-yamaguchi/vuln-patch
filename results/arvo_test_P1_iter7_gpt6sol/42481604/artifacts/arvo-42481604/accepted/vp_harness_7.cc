#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <stdio.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8 || size > (1u << 20))
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);

  // Force RAR5 instead of registering formats with support_format_all:
  // combining that registration with set_format registers RAR5 twice.
  if (archive_read_set_format(a, ARCHIVE_FORMAT_RAR_V5) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
    struct archive_entry *entry = nullptr;
    for (int i = 0; i < 4; ++i) {
      int ret = archive_read_next_header(a, &entry);
      if (ret == ARCHIVE_RETRY)
        continue;
      if (ret != ARCHIVE_OK && ret != ARCHIVE_WARN)
        break;

      FILE *output = tmpfile();
      if (output == nullptr)
        break;

      // This API drains the entry through archive_read_data_block and the
      // RAR5 decoder, writing its output to a temporary regular file.
      ret = archive_read_data_into_fd(a, fileno(output));
      fclose(output);
      if (ret == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}