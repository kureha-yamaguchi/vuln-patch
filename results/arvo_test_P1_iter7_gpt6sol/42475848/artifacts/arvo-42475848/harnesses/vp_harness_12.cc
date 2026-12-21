#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include "archive_entry.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void ExtractEntries(const uint8_t *bytes, size_t size,
                           const char *path, bool explicit_writer) {
  struct archive *reader = archive_read_new();
  if (reader == nullptr)
    return;

  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  struct archive *writer = nullptr;
  if (explicit_writer) {
    writer = archive_write_disk_new();
    if (writer == nullptr) {
      archive_read_free(reader);
      return;
    }
    archive_write_disk_set_options(writer, 0);
  }

  if (archive_read_open_memory(reader, bytes, size) == ARCHIVE_OK) {
    struct archive_entry *entry;
    while (archive_read_next_header(reader, &entry) == ARCHIVE_OK) {
      // Preserve the archive's size and data while confining disk writes to
      // one regular file in the harness's temporary directory.
      archive_entry_set_pathname(entry, path);
      archive_entry_set_hardlink(entry, nullptr);
      archive_entry_set_symlink(entry, nullptr);
      archive_entry_set_filetype(entry, AE_IFREG);
      archive_entry_set_perm(entry, 0600);

      unlink(path);
      int result = explicit_writer
                       ? archive_read_extract2(reader, entry, writer)
                       : archive_read_extract(reader, entry, 0);
      unlink(path);
      if (result == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(reader);
  if (writer != nullptr)
    archive_write_free(writer);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char directory[] = "/tmp/libarchive-h3-XXXXXX";
  static const bool directory_ready = mkdtemp(directory) != nullptr;
  if (!directory_ready || size < 8 || size > (4u << 20))
    return 0;

  char path[sizeof(directory) + 16];
  snprintf(path, sizeof(path), "%s/entry", directory);

  // Keep all fuzz-controlled RAR5 header fields and compressed bytes intact.
  // Supplying the fixed dialect signature also lets mutations of the signature
  // continue to exercise the extraction route.
  static const uint8_t rar5_signature[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  const uint8_t *encoded_headers_and_data = data + 8;
  const size_t encoded_size = size - 8;
  std::vector<uint8_t> rar5(rar5_signature, rar5_signature + 8);
  rar5.insert(rar5.end(), encoded_headers_and_data,
              encoded_headers_and_data + encoded_size);

  // Exercise the other public extraction entry point first. For the recorded
  // RAR5 seed, this container is byte-for-byte identical to the input.
  ExtractEntries(rar5.data(), rar5.size(), path, false);

  // The assigned extract2 route receives the original fuzz buffer unchanged.
  ExtractEntries(data, size, path, true);
  return 0;
}