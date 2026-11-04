#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4: read_bits_32 — large-distance match path.
//
// Route: drive a RAR5 container through archive_read_next_header +
// archive_read_data so the decoder reaches do_uncompress_block, which calls
// read_bits_32(rar, p, &add) when dbits > 4 (dist_slot/2-1 > 4). read_bits_32
// reads 4 bytes p[in_addr..in_addr+3] with no explicit upper bound, so when
// the block buffer is trimmed and the bit cursor sits near the end, the same
// over-read hazard as read_bits_16 surfaces here on the distance path.
//
// This harness differs from the anchored set by:
//   - exercising archive_read_data_block as the data-draining call (a public
//     entry no accepted harness in this role drives into the region), and
//   - keeping the format forced to RAR5 (archive_read_support_format_rar5)
//     so the fuzzer starts inside the right dialect, then draining via the
//     block API which funnels through rar5_read_data -> do_unpack ->
//     uncompress_file -> ... -> do_uncompress_block -> read_bits_32.
//
// The fuzzer owns the compressed payload bytes; we only splice a fixed RAR5
// signature prefix in front so mutations stay in-dialect. We do NOT hard-code
// the PoC bytes.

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
const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Build the container in the harness: ensure a valid RAR5 signature sits
  // at the front, then splice the fuzzer-owned bytes immediately after. If
  // the fuzzed input already begins with the signature (e.g. the seed PoC),
  // pass it through verbatim so the recorded seed stays a valid anchor.
  std::vector<uint8_t> container;
  bool has_sig = (size >= sizeof(kRar5Sig) &&
                  memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Sig) + size);
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Narrow the format to RAR5 so fuzzer bytes are interpreted in-dialect and
  // we drive straight into the rar5 decompression region. Filters stay broad.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;
  while (header_count < 8) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // Drain entry data via archive_read_data_block — this is the public data
    // path that calls archive_read_data_block -> rar5_read_data -> do_unpack
    // -> uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block, where a dist_slot with dbits > 4 forces the
    // read_bits_32 over-read on a trimmed block buffer.
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t offset = 0;
    int bret;
    int guard = 0;
    while ((bret = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++guard > 4096)
        break;
    }
    if (bret == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}