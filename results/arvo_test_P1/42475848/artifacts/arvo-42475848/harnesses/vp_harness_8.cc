#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

namespace {
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Use the first byte to select a driving strategy, so mutations of the PoC
  // explore several distinct routes into the rar5 unpack/skip region, while
  // the bulk of the bytes remain the untouched PoC payload (the anchored
  // bytes-to-API mapping: raw (buf,len) handed to archive_read_open).
  const uint8_t mode = data[0];

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Explicitly enable the rar5 format (and keep the generic coverage too) so
  // the recorded PoC still parses as it did under the reference harness.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // Route selection. Each branch reaches the update_crc/crc32 region through
    // a different public call path:
    //   - block: rar5_read_data via archive_read_data_block (sparse-aware path)
    //   - skip:  rar5_read_data_skip -> do_unstore_file -> update_crc
    //   - data:  the classic archive_read_data loop (anchor path)
    const uint8_t route = (uint8_t)(mode + (uint8_t)header_count) % 3;

    if (route == 0) {
      // ROUTE: block-oriented reading. This drives rar5_read_data through
      // archive_read_data_block, exercising offset/size bookkeeping that feeds
      // push_data_ready -> update_crc -> crc32 with block/offset values that
      // the plain archive_read_data loop normalises away.
      for (;;) {
        const void *block = NULL;
        size_t block_size = 0;
        int64_t offset = 0;
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r < ARCHIVE_OK)
          break;
        // Oracle: a correctly produced data block must present a non-NULL
        // buffer whenever it claims a non-zero size. update_crc/crc32 read
        // exactly block_size bytes from the window pointer; if the unpacker
        // ever hands out size>0 with a NULL buffer, crc32 would deref NULL --
        // the same class of fault as the recorded SEGV, surfaced before any
        // copy. This relation holds for any correct implementation.
        if (block_size > 0 && block == NULL) {
          fprintf(stderr,
                  "[oracle:nullblock] archive_read_data_block returned "
                  "size=%zu with NULL buffer\n",
                  block_size);
          std::abort();
        }
        // Touch the bytes the engine just vouched for (and that update_crc
        // would have CRC'd), so an invalid pointer/length is caught here on a
        // fixed build where the original SEGV no longer occurs.
        if (block != NULL && block_size > 0) {
          volatile uint8_t sink = 0;
          const uint8_t *p = reinterpret_cast<const uint8_t *>(block);
          sink ^= p[0];
          sink ^= p[block_size - 1];
          (void)sink;
        }
      }
    } else if (route == 1) {
      // ROUTE: skip. This reaches rar5_read_data_skip -> do_unstore_file,
      // which calls update_crc directly (a sibling call site to push_data_ready
      // that the accepted harnesses did not drive). For solid archives this
      // still fully processes the stream, building the window buffer and
      // running CRC over it.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // ROUTE: anchor. Classic archive_read_data loop -- same bytes-to-API
      // mapping as the reference harness, reproducing the original route into
      // do_uncompress_file -> push_data -> push_data_ready -> update_crc.
      std::vector<uint8_t> data_buffer(4096, 0);
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    }

    if (header_count > 64)
      break;
  }

  archive_read_free(a);
  return 0;
}