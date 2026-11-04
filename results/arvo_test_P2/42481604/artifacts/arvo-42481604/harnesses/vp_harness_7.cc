#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to rar5 so mutations of the PoC stay inside the touched region,
  // but keep the filters generic so the anchored bytes still parse.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Open a sink fd so we exercise the archive_read_data_into_fd path, which
  // drives rar5_read_data through archive_read_data_block repeatedly -- a
  // different route into the decompression region than the generic
  // archive_read_data loop the reference harness uses.
  int devnull = open("/dev/null", O_WRONLY);

  struct archive_entry *entry;
  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Metamorphic/consistency oracle: record the declared entry size (if the
    // library claims to know it) so we can compare it against the number of
    // bytes we actually manage to extract. A correct implementation must never
    // emit more bytes than it declared as the unpacked size.
    int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    if (devnull >= 0) {
      // Primary new route: stream the whole entry into the fd. This internally
      // loops archive_read_data_block -> rar5_read_data -> do_unpack ->
      // uncompress_file -> process_block -> do_uncompress_block -> decode_number
      // -> read_bits_16.
      archive_read_data_into_fd(a, devnull);
    } else {
      // Fallback: manual block loop so we still reach the region if /dev/null
      // is unavailable in the sandbox.
      const void *block;
      size_t block_size;
      int64_t offset;
      int64_t total = 0;
      while (1) {
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
          break;
        if (r == ARCHIVE_RETRY)
          continue;
        total += (int64_t)block_size;

        // Oracle: if the format told us a non-negative unpacked size, the
        // cumulative extracted byte count must not exceed it. The rar5 reader
        // itself guards "Unpacker has written too many bytes" against its
        // internal unpacked_size; this cross-checks the same invariant from
        // the public API's point of view, which no sanitizer validates.
        if (declared_size >= 0 && total > declared_size) {
          fprintf(stderr,
                  "[oracle:unpacked-size-overrun] extracted %lld bytes but "
                  "entry declared %lld\n",
                  (long long)total, (long long)declared_size);
          std::abort();
        }
      }
    }
  }

  if (devnull >= 0)
    close(devnull);

  archive_read_free(a);
  return 0;
}