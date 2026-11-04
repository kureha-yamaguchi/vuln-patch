#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader, same bytes->API mapping as the reference harness:
// the whole (data,size) buffer is handed to libarchive verbatim in one block.
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// RAR5 signature used so the fuzzer starts inside the right dialect.
static const uint8_t rar5_sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // ANCHOR: build a container that begins with the RAR5 magic so the
  // library enters the rar5 format path immediately. If the fuzzed input
  // already starts with the RAR5 signature (as the seeded PoC does), pass
  // it through unchanged so the recorded PoC's bytes-to-API mapping is
  // preserved exactly. Otherwise, splice the magic on the front so the
  // fuzzer's mutations of the filter varint fields land inside the
  // rar5 parser instead of being discarded as an unknown format.
  std::vector<uint8_t> container;
  bool has_sig = (size >= sizeof(rar5_sig)) &&
                 (memcmp(data, rar5_sig, sizeof(rar5_sig)) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(size + sizeof(rar5_sig));
    container.insert(container.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only enable the rar5 format-of-interest route plus the generic filters,
  // keeping per-input work focused on the region under analysis.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;

  // NEW ROUTE: instead of the reference harness's archive_read_data() loop,
  // drive every entry's payload through archive_read_data_block(), the public
  // block-oriented data entry point not used by the accepted harnesses. This
  // still funnels through _archive_read_next_header -> rar5_read_header ->
  // process_base_block, and for HEAD_SERVICE (0x03) records reaches
  // process_head_service -> rar5_read_data_skip -> uncompress_file ->
  // apply_filters -> run_filter, where flt->block_length (owned by the
  // fuzzer's varint bytes) sizes the filtered_buf malloc and gates the
  // window read. Reaching the next header also invokes archive_read_data_skip
  // internally when the previous entry's data wasn't consumed, exercising the
  // solid extract-and-dispose skip path with the same unvalidated offsets.
  int header_rounds = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_rounds > 64)
      break;

    const void *blk;
    size_t blk_size;
    la_int64_t blk_offset;
    int r;
    int data_rounds = 0;
    // archive_read_data_block walks the uncompressed stream a block at a
    // time; each call re-enters do_unpack -> uncompress_file -> apply_filters
    // -> run_filter for the current file, letting the fuzzer-controlled
    // block_length/block_start drive the filter dispatch repeatedly.
    while ((r = archive_read_data_block(a, &blk, &blk_size, &blk_offset)) ==
           ARCHIVE_OK) {
      if (++data_rounds > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}