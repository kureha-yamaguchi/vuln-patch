#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include "archive_entry.h"

#include <cerrno>
#include <cstdlib>
#include <string>
#include <unistd.h>

// The OSS-Fuzz link command omits libacl, although this libarchive build
// references it through the disk writer. ACL extraction is not enabled here;
// these fallbacks report unsupported ACL operations if one is attempted.
extern "C" {
void *acl_get_fd(...) { errno = ENOTSUP; return nullptr; }
void *acl_get_file(...) { errno = ENOTSUP; return nullptr; }
void *acl_init(...) { errno = ENOTSUP; return nullptr; }
void *acl_get_qualifier(...) { errno = ENOTSUP; return nullptr; }
int acl_get_entry(...) { return 0; }
int acl_get_tag_type(...) { errno = ENOTSUP; return -1; }
int acl_get_perm(...) { errno = ENOTSUP; return -1; }
int acl_get_permset(...) { errno = ENOTSUP; return -1; }
int acl_create_entry(...) { errno = ENOTSUP; return -1; }
int acl_set_tag_type(...) { errno = ENOTSUP; return -1; }
int acl_set_qualifier(...) { errno = ENOTSUP; return -1; }
int acl_clear_perms(...) { errno = ENOTSUP; return -1; }
int acl_add_perm(...) { errno = ENOTSUP; return -1; }
int acl_set_fd(...) { errno = ENOTSUP; return -1; }
int acl_set_file(...) { errno = ENOTSUP; return -1; }
int acl_free(...) { return 0; }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static char directory[] = "/tmp/libarchive-fuzz-XXXXXX";
  static const bool directory_ready = mkdtemp(directory) != nullptr;
  if (!directory_ready)
    return 0;

  static const std::string destination = std::string(directory) + "/entry";
  unlink(destination.c_str());

  struct archive *reader = archive_read_new();
  if (!reader)
    return 0;

  archive_read_support_filter_all(reader);
  archive_read_support_format_all(reader);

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

  struct archive_entry *entry = nullptr;
  for (unsigned count = 0;
       count < 8 && archive_read_next_header(reader, &entry) == ARCHIVE_OK;
       ++count) {
    // Change only the extraction destination and file type. The archive
    // bytes, including its RAR5 sizes, checksums and compressed data, remain
    // unchanged for archive_read_extract2's data-copying path.
    archive_entry_set_pathname(entry, destination.c_str());
    archive_entry_set_filetype(entry, AE_IFREG);
    archive_entry_set_perm(entry, 0600);
    archive_entry_set_hardlink(entry, nullptr);
    archive_entry_set_symlink(entry, nullptr);

    if (archive_read_extract2(reader, entry, writer) == ARCHIVE_FATAL)
      break;
  }

  archive_write_free(writer);
  archive_read_free(reader);
  unlink(destination.c_str());
  return 0;
}