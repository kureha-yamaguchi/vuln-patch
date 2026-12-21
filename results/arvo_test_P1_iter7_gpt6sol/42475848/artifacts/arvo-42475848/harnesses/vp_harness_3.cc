#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include "archive_entry.h"
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the archive bytes unchanged: in particular, the recorded RAR5 PoC
  // must be passed to libarchive with the same byte-to-input mapping.
  static char directory[] = "/tmp/libarchive-rar5-extract-XXXXXX";
  static char *const temporary_directory = mkdtemp(directory);
  if (!temporary_directory)
    return 0;

  char destination[sizeof(directory) + 16];
  std::snprintf(destination, sizeof(destination), "%s/entry",
                temporary_directory);
  unlink(destination);

  struct archive *reader = archive_read_new();
  if (!reader)
    return 0;
  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  struct archive *writer = archive_write_disk_new();
  if (!writer) {
    archive_read_free(reader);
    return 0;
  }
  archive_write_disk_set_options(
      writer, ARCHIVE_EXTRACT_SECURE_SYMLINKS |
                  ARCHIVE_EXTRACT_SECURE_NODOTDOT);

  if (archive_read_open_memory(reader, data, size) == ARCHIVE_OK) {
    struct archive_entry *entry;
    unsigned entries = 0;
    while (entries++ < 32 &&
           archive_read_next_header(reader, &entry) == ARCHIVE_OK) {
      // Extract only a regular file at a path controlled by the harness.
      // Leave its declared size and archive data unchanged.
      archive_entry_set_pathname(entry, destination);
      archive_entry_set_hardlink(entry, nullptr);
      archive_entry_set_symlink(entry, nullptr);
      archive_entry_set_mode(entry, 0100600);

      if (archive_read_extract2(reader, entry, writer) == ARCHIVE_FATAL)
        break;
      unlink(destination);
    }
  }

  archive_write_free(writer);
  archive_read_free(reader);
  unlink(destination);
  return 0;
}