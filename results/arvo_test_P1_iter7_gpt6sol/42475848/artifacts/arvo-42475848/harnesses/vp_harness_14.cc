#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <fcntl.h>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Exercise block-oriented copying without linking the disk writer, which
  // requires an ACL library absent from this build.
  static const int output_fd = open("/dev/null", O_WRONLY);
  if (output_fd < 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
    struct archive_entry *entry;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      if (archive_read_data_into_fd(a, output_fd) == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}