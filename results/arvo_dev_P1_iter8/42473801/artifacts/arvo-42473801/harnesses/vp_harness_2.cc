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
  if (size < 8)
    return 0;

  // Build a container in-memory from the fuzz bytes. The reference harness
  // maps (data, size) straight into the reader callback, which is what makes
  // the recorded RAR5 PoC a valid seed. We keep that mapping verbatim: the
  // PoC's magic/header/filter-descriptor bytes (including the block_length
  // field this harness is probing) are passed through untouched, so the
  // fuzzer starts inside the RAR5 dialect and can mutate block_length freely.
  std::vector<uint8_t> payload(data, data + size);

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // NEW ROUTE: register the RAR5 format specifically (plus the generic ones
  // for robustness), rather than the generic support_format_all path the
  // reference harness uses. This takes a different registration ordering into
  // the same rar5_read_header -> process_base_block -> rar5_read_data_skip ->
  // uncompress_file -> apply_filters -> run_filter chain.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {payload.data(), payload.size()};

  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Drive the parsed state deeper than the reference harness: instead of
  // always consuming entry data via archive_read_data(), we alternate between
  // archive_read_data_skip() (a public entry NOT used by accepted harnesses)
  // and archive_read_data_block(). For a solid RAR5 archive, read_data_skip
  // routes through rar5_read_data_skip -> rar5_read_data -> uncompress_file,
  // which is exactly the uncompress/apply_filters/run_filter chain where the
  // filtered_buf = malloc(flt->block_length) allocation (H3) lives. This
  // reaches run_filter along a skip-driven path rather than a read-driven one.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Alternate the consumption strategy per header so that both the skip
    // path and the block-read path exercise the same solid-window filter
    // state. Both ultimately pump do_uncompress_file -> apply_filters.
    if ((header_count & 1) == 0) {
      // Skip path: solid archives must still unpack internally to advance
      // the window buffer, so this reaches run_filter / run_e8e9_filter.
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
    } else {
      // Block-read path: pull decompressed data (and filtered output) out
      // through archive_read_data_block, driving the same filter machinery.
      const void *blk = nullptr;
      size_t blk_size = 0;
      la_int64_t blk_off = 0;
      int rret;
      int iter = 0;
      while ((rret = archive_read_data_block(a, &blk, &blk_size, &blk_off)) ==
             ARCHIVE_OK) {
        if (++iter > 100000)
          break;
      }
      if (rret == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}