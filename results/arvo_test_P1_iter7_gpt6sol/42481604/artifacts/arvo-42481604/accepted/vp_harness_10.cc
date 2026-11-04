#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include "archive_entry.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

// This OSS-Fuzz build contains libarchive's disk writer but does not link
// libacl. Weak fallbacks let extraction proceed without ACL support.
#define ACL_ERROR(name) \
  extern "C" __attribute__((weak)) int name(...) { return -1; }
#define ACL_NULL(name) \
  extern "C" __attribute__((weak)) void *name(...) { return nullptr; }

ACL_NULL(acl_get_file)
ACL_NULL(acl_get_fd)
ACL_NULL(acl_get_qualifier)
ACL_NULL(acl_init)
ACL_ERROR(acl_get_entry)
ACL_ERROR(acl_get_tag_type)
ACL_ERROR(acl_get_permset)
ACL_ERROR(acl_get_perm)
ACL_ERROR(acl_free)
ACL_ERROR(acl_set_fd)
ACL_ERROR(acl_create_entry)
ACL_ERROR(acl_set_tag_type)
ACL_ERROR(acl_set_qualifier)
ACL_ERROR(acl_clear_perms)
ACL_ERROR(acl_add_perm)
ACL_ERROR(acl_set_file)

#undef ACL_ERROR
#undef ACL_NULL

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

struct Scratch {
  char directory[sizeof("/tmp/libarchive-rar5-XXXXXX")];
  char output[sizeof("/tmp/libarchive-rar5-XXXXXX/extracted")];
  bool ready;

  Scratch() : directory("/tmp/libarchive-rar5-XXXXXX"), output(), ready(false) {
    if (mkdtemp(directory) != nullptr) {
      snprintf(output, sizeof(output), "%s/extracted", directory);
      ready = true;
    }
  }

  ~Scratch() {
    if (ready) {
      unlink(output);
      rmdir(directory);
    }
  }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static Scratch scratch;
  if (!scratch.ready || size == 0 || size > (1u << 20))
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive *disk = archive_write_disk_new();
  if (disk == nullptr) {
    archive_read_free(a);
    return 0;
  }

  archive_write_disk_set_options(
      disk, ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NODOTDOT);

  struct archive_entry *entry = nullptr;
  for (unsigned i = 0; i < 8; ++i) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Keep the archive input unchanged. Only the extraction destination is
    // replaced; no filename or link target from the archive reaches the disk.
    unlink(scratch.output);
    archive_entry_set_pathname(entry, scratch.output);
    archive_entry_set_hardlink(entry, nullptr);
    archive_entry_set_symlink(entry, nullptr);
    archive_entry_set_filetype(entry, AE_IFREG);

    ret = archive_read_extract2(a, entry, disk);
    unlink(scratch.output);
    if (ret == ARCHIVE_FATAL)
      break;
  }

  archive_write_free(disk);
  archive_read_free(a);
  return 0;
}