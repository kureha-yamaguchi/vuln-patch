#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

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
  // Keep the reference harness' bytes->API mapping: feed (data,size) whole
  // through the custom reader. The recorded PoC is a RAR5 stream; we drive it
  // specifically into the rar5 format reader and then into the filter /
  // uncompress code via a DIFFERENT consumption route than the generic target:
  //   - force the rar5 format only (archive_read_support_format_rar5),
  //   - walk headers and, for each entry, consume with archive_read_data_block
  //     (an uncovered public entry) which flows through do_unpack ->
  //     uncompress_file -> do_uncompress_file -> apply_filters -> run_filter
  //     -> run_e8e9_filter -> circular_memcpy,
  //   - and interleave explicit archive_read_data_skip() calls which route
  //     through rar5_read_data_skip from the header-processing path
  //     (process_base_block / process_head_service), a sibling entry into the
  //     same filter region that the generic harness does not deterministically
  //     exercise in this order.

  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to the rar family so mutations stay in-region and we hammer the
  // rar5 solid-archive filter path rather than wandering into other formats.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_rar(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Pull the uncompressed size: solid archives need prior files decoded to
    // set up the window buffer, so reading data on each entry builds the
    // state that run_e8e9_filter / circular_memcpy depend on.
    int64_t declared_size = 0;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    // Route A: consume via archive_read_data_block (uncovered public API).
    // This reaches do_unpack -> uncompress_file -> apply_filters -> run_filter.
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t block_off = 0;
    int r;
    int blocks = 0;
    while ((r = archive_read_data_block(a, &block, &block_size, &block_off)) ==
           ARCHIVE_OK) {
      // Metamorphic/consistency oracle: a correct reader must never report a
      // data block whose claimed offset exceeds the declared file size by more
      // than one block, nor a block pointer that is NULL with nonzero size.
      if (block == nullptr && block_size != 0) {
        fprintf(stderr,
                "[oracle:rar5_block_null] NULL block with size=%zu\n",
                block_size);
        std::abort();
      }
      if (declared_size > 0 && block_off > declared_size &&
          (uint64_t)(block_off - declared_size) > block_size) {
        fprintf(stderr,
                "[oracle:rar5_block_offset] block_off=%lld exceeds "
                "declared_size=%lld (block_size=%zu)\n",
                (long long)block_off, (long long)declared_size, block_size);
        std::abort();
      }
      if (++blocks > 100000)
        break;
    }

    if (r == ARCHIVE_FATAL)
      break;

    // Route B: explicitly skip whatever remains. For solid archives this
    // re-enters rar5_read_data_skip -> rar5_read_data -> do_unpack and drives
    // the same filter chain from the skip path (the process_head_service /
    // process_base_block sibling route into the region), exercising
    // re-entrant skip_mode handling that the generic harness only hits
    // implicitly between headers.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}