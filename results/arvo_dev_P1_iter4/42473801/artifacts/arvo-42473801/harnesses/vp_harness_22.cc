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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a little room to carve control bytes.
  if (size < 16)
    return 0;

  // Carve a small control header from the first bytes so the fuzzer explicitly
  // owns the "dialect" selector and can vary how we present the container,
  // while the bulk of the bytes flow straight into the RAR5 parser (the PoC
  // bytes-to-API mapping: raw bytes -> archive_read_open reader callback).
  const uint8_t mode = data[0];
  // Remaining bytes are the payload we hand to the parser.
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Build the input container. In most modes we PREPEND a fresh RAR5 magic so
  // the parser is guaranteed to enter the RAR5 format handler and march into
  // process_base_block -> process_head_file -> (filter descriptors) ->
  // rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter,
  // letting mutations of the payload drive the filter block_start/block_length
  // varints to extreme values (0, huge, overflowing) at the run_filter malloc
  // and the circular_memcpy range.
  std::vector<uint8_t> container;

  switch (mode & 0x03) {
    case 0:
      // Prepend a clean RAR5 magic, then the (possibly magic-less) payload.
      container.insert(container.end(), kRar5Magic, kRar5Magic + sizeof(kRar5Magic));
      container.insert(container.end(), payload, payload + payload_len);
      break;
    case 1:
      // Prepend magic and ALSO append a trailing copy of the payload, so a
      // second embedded RAR5 volume (like the PoC's two "RaR!" markers) gets a
      // second shot through scan_for_signature / process_base_block.
      container.insert(container.end(), kRar5Magic, kRar5Magic + sizeof(kRar5Magic));
      container.insert(container.end(), payload, payload + payload_len);
      container.insert(container.end(), kRar5Magic, kRar5Magic + sizeof(kRar5Magic));
      container.insert(container.end(), payload, payload + payload_len);
      break;
    default:
      // Pass the payload through unmodified (it may already carry its own
      // magic, as the seed PoC does). This preserves the exact PoC mapping
      // when the fuzzer leaves the leading bytes intact.
      container.insert(container.end(), payload, payload + payload_len);
      break;
  }

  if (container.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // NEW ROUTE: restrict to the RAR5 format handler specifically rather than
  // registering every format. This forces the bytes through the RAR5 parser
  // (the touched region) instead of letting another format claim them.
  archive_read_support_format_rar5(a);
  // Also allow filters so compressed-wrapped RAR5 streams still reach it.
  archive_read_support_filter_all(a);

  // Exercise the RAR5 option-parsing route (uncovered entry path) before open.
  // These are best-effort; invalid options are harmless and just return error.
  archive_read_set_options(a, "rar5:");
  archive_read_set_option(a, "rar5", NULL, NULL);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_iters = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_iters > 64)
      break;

    // NEW CONSUMER ROUTE: use archive_read_data_block instead of
    // archive_read_data. This public entry reaches
    // archive_read_data_block -> rar5_read_data -> do_unpack ->
    // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter,
    // where run_filter mallocs filtered_buf of flt->block_length (attacker
    // controlled) and dispatches to the filter runners whose circular_memcpy
    // reads the unvalidated [solid_offset+block_start, +block_length) window
    // range. The fuzzer owns those varints via the payload bytes.
    const void *block;
    size_t block_size;
    la_int64_t block_offset;
    int data_iters = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      if (++data_iters > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Also drive the explicit skip path (solid-archive extract-and-dispose),
    // which is the exact route the recorded PoC used into rar5_read_data_skip.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}