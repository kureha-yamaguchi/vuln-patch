#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct archive *reader = archive_read_new();
  if (reader == nullptr)
    return 0;

  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  // Keep the fuzz bytes unchanged, as in the reference target.
  if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
    archive_read_free(reader);
    return 0;
  }

  // A memory-backed writer avoids filesystem access and the disk writer's
  // unavailable ACL linkage while exercising archive_read_extract2.
  struct archive *writer = archive_write_new();
  if (writer != nullptr) {
    std::vector<uint8_t> output(1 << 20);
    size_t output_used = 0;

    if (archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK &&
        archive_write_open_memory(writer, output.data(), output.size(),
                                  &output_used) == ARCHIVE_OK) {
      struct archive_entry *entry = nullptr;
      for (unsigned i = 0; i < 32 &&
                           archive_read_next_header(reader, &entry) == ARCHIVE_OK;
           ++i) {
        if (archive_read_extract2(reader, entry, writer) < ARCHIVE_OK)
          break;
      }
      archive_write_close(writer);
    }
    archive_write_free(writer);
  }

  archive_read_free(reader);
  return 0;
}