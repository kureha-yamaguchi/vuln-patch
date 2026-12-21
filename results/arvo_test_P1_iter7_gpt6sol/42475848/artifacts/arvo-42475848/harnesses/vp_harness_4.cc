#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

#include <cstdio>
#include <cstdlib>
#include <unistd.h>

#include "archive_entry.h"

// This OSS-Fuzz link does not supply libacl, although libarchive's disk writer
// references it. Fail closed if the optional ACL path is invoked.
extern "C" {
__attribute__((weak)) void *acl_init(...) { return nullptr; }
__attribute__((weak)) int acl_get_entry(...) { return -1; }
__attribute__((weak)) int acl_set_fd(...) { return -1; }
__attribute__((weak)) int acl_create_entry(...) { return -1; }
__attribute__((weak)) int acl_set_tag_type(...) { return -1; }
__attribute__((weak)) int acl_set_qualifier(...) { return -1; }
__attribute__((weak)) int acl_get_permset(...) { return -1; }
__attribute__((weak)) int acl_clear_perms(...) { return -1; }
__attribute__((weak)) int acl_add_perm(...) { return -1; }
__attribute__((weak)) int acl_set_file(...) { return -1; }
__attribute__((weak)) int acl_free(...) { return -1; }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  static char directory[] = "/tmp/libarchive-extract-fuzz-XXXXXX";
  static const bool directory_ready = mkdtemp(directory) != nullptr;
  if (!directory_ready)
    return 0;

  char destination[sizeof(directory) + 16];
  std::snprintf(destination, sizeof(destination), "%s/item", directory);

  struct archive *reader = archive_read_new();
  if (!reader)
    return 0;
  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

  // The entire fuzz input remains the archive, including the PoC's RAR5
  // headers and the fields controlling decoded output positions and CRC.
  if (archive_read_open_memory(reader, data, size) != ARCHIVE_OK) {
    archive_read_free(reader);
    return 0;
  }

  struct archive *writer = archive_write_disk_new();
  if (!writer) {
    archive_read_free(reader);
    return 0;
  }
  archive_write_disk_set_options(
      writer, ARCHIVE_EXTRACT_SECURE_SYMLINKS |
                  ARCHIVE_EXTRACT_SECURE_NODOTDOT);

  struct archive_entry *entry;
  for (unsigned count = 0;
       count < 32 && archive_read_next_header(reader, &entry) == ARCHIVE_OK;
       ++count) {
    unlink(destination);
    rmdir(destination);

    // Constrain every extracted entry to one ordinary file in our private
    // directory, regardless of names or link targets in the archive.
    archive_entry_set_pathname(entry, destination);
    archive_entry_set_hardlink(entry, nullptr);
    archive_entry_set_symlink(entry, nullptr);
    archive_entry_set_mode(entry, AE_IFREG | 0600);

    int result = archive_read_extract2(reader, entry, writer);
    unlink(destination);
    rmdir(destination);
    if (result == ARCHIVE_FATAL)
      break;
  }

  archive_write_free(writer);
  archive_read_free(reader);
  unlink(destination);
  rmdir(destination);
  return 0;
}