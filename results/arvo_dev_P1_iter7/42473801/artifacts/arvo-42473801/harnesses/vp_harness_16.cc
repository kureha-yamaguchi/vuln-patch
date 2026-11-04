#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Non-solid RAR5 route into circular_memcpy via do_unpack / archive_read_data_block.
//
// H3: reach run_e8e9_filter -> circular_memcpy along the NON-SOLID extraction
// path (archive_read_data / archive_read_data_block -> do_unpack -> uncompress_file
// -> do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter) rather
// than the solid skip-mode path (rar5_read_data_skip) the recorded PoC used.
//
// We prepend the fixed RAR5 signature so the library takes the rar5 branch
// immediately, then hand the rest of the fuzz bytes straight through as the
// container body. The fuzzer owns everything after the signature, including the
// HEAD_MAIN flags (solid vs non-solid) and every filter descriptor field
// (block_start / block_length) that circular_memcpy trusts without bounds.

static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00  // "Rar!\x1a\x07\x01\x00"
};

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a little body to form a meaningful container.
  if (size < 8)
    return 0;

  // Build the container: fixed signature + fuzz-controlled body.
  //
  // The reference harness passes (buf,len) verbatim. The recorded PoC already
  // begins with the RAR5 signature, so when the fuzzer mutates it the body it
  // produces is itself a valid rar5 stream; prepending another signature here
  // would double it. Instead, if the input already starts with the signature we
  // pass it through unchanged (anchor preservation); otherwise we splice the
  // signature in front so the fuzzer starts inside the rar5 dialect even when
  // it mutates away the magic.
  std::vector<uint8_t> container;
  bool has_sig = (size >= sizeof(kRar5Sig)) &&
                 (memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Sig) + size);
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Restrict to the rar5 format: we want the fuzzer's energy spent on the
  // rar5 filter machinery, not on other format detectors.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_none(a);

  Buffer buffer = {container.data(), container.size()};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  // Walk headers. For each entry, drive extraction via archive_read_data_block,
  // which pulls through do_unpack -> uncompress_file -> do_uncompress_file ->
  // apply_filters -> run_filter -> run_e8e9_filter on the NON-SOLID path. This
  // is the distinct route: the block-based data API feeding the filter engine
  // for a normally-extracted (non-skip) file, as opposed to the solid
  // skip-mode extraction in the original PoC.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;  // keep per-input work bounded

    const void *block = NULL;
    size_t block_size = 0;
    la_int64_t offset = 0;
    int r;
    int iters = 0;

    // Pull compressed data blocks; this is the route that reaches the filter
    // engine for the current (non-solid) entry.
    while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++iters > 4096)
        break;  // guard against pathological loops
    }

    if (r == ARCHIVE_FATAL)
      break;
    // ARCHIVE_EOF / ARCHIVE_WARN / ARCHIVE_RETRY: move on to next header.
  }

  archive_read_free(a);
  return 0;
}