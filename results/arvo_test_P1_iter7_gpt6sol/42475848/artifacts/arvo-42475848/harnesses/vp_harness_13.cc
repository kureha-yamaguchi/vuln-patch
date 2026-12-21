#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the recorded archive bytes unchanged.
  struct archive *reader = archive_read_new();
  if (reader == nullptr)
    return 0;

  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);
  if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
    archive_read_free(reader);
    return 0;
  }

  // An in-memory writer lets extract2 take its block-copying path without
  // linking the disk writer or writing fuzz-controlled paths to the filesystem.
  struct archive *writer = archive_write_new();
  if (writer == nullptr) {
    archive_read_free(reader);
    return 0;
  }

  static uint8_t output[1 << 20];
  size_t output_used = 0;
  if (archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK &&
      archive_write_open_memory(writer, output, sizeof(output),
                                &output_used) == ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned i = 0;
         i < 64 && archive_read_next_header(reader, &entry) == ARCHIVE_OK;
         ++i) {
      archive_entry_set_pathname(entry, "entry");
      archive_entry_set_filetype(entry, AE_IFREG);
      archive_entry_set_perm(entry, 0600);

      if (archive_read_extract2(reader, entry, writer) != ARCHIVE_OK)
        break;
    }
  }

  archive_write_free(writer);
  archive_read_free(reader);
  return 0;
}