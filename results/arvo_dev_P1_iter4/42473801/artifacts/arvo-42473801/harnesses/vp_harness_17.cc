#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader state for archive_read_open2 custom callbacks.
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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a reasonable minimum of fuzz bytes to carve the filter-bearing body.
  if (size < 16)
    return 0;

  // ---------------------------------------------------------------------------
  // Build a RAR5 container in-memory. The reference harness feeds (data,size)
  // straight to the reader with no re-encoding; we keep that bytes->API mapping
  // for the *body* of the archive, but we PREPEND a fixed RAR5 signature so the
  // library immediately selects the rar5 reader branch (process_base_block ->
  // rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter ->
  // run_arm_filter / run_e8e9_filter / run_delta_filter). This places the
  // fuzzer "inside the right dialect" so its mutations shape the filter
  // descriptor fields (flt->type, flt->block_start, flt->block_length) that
  // control the unchecked window read, rather than having to rediscover the
  // magic from scratch.
  //
  // The PoC itself begins with the same signature, so passing the recorded PoC
  // in as the body keeps it a valid seed: we only prepend the 8-byte magic,
  // and mutations of the remaining bytes drive the filter type toward ARM
  // (FILTER_ARM) and oversized block_start/block_length — exactly the H3 site.
  // ---------------------------------------------------------------------------

  std::vector<uint8_t> container;
  container.reserve(size + sizeof(kRar5Sig));

  // If the fuzz input already starts with the RAR5 signature (e.g. the seeded
  // PoC), use it verbatim so it anchors on the known route. Otherwise prepend
  // the fixed signature so the body is interpreted as RAR5 structures.
  bool already_rar5 =
      size >= sizeof(kRar5Sig) &&
      memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0;

  if (already_rar5) {
    container.assign(data, data + size);
  } else {
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
  }

  // ---------------------------------------------------------------------------
  // Route A (NEW ROUTE): drive the parsed RAR5 state through the public
  // archive_read_data_block() entry point. This public API lands in
  // do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters ->
  // run_filter, and (for ARM filter descriptors) run_arm_filter, giving a
  // distinct public data-read path into the region than the generic
  // archive_read_data() used by the reference harness.
  // ---------------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open2(a, &buffer, NULL, reader_callback, NULL, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr_ret;
        int headers = 0;
        while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          // Use archive_read_data_block as the data sink: this is the
          // uncovered public entry that pulls decompressed blocks and exercises
          // the filter runners (including run_arm_filter) through a different
          // call order than archive_read_data().
          const void *blk = NULL;
          size_t blk_sz = 0;
          la_int64_t blk_off = 0;
          int dret;
          int blocks = 0;
          while ((dret = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
                 ARCHIVE_OK) {
            if (++blocks > 4096)
              break;
          }
          if (dret == ARCHIVE_FATAL)
            break;
          if (++headers > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // Route B: re-drive the same container, but this time force the solid /
  // skip-and-extract path by reading header then skipping data. The skip path
  // (rar5_read_data_skip in solid archives) extracts-and-disposes, which is the
  // exact chain the recorded PoC takes into run_filter. Doing this as a second,
  // independent open keeps per-input work bounded while ensuring the ARM-filter
  // dispatch is reachable even when the data-block route short-circuits.
  // ---------------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open2(a, &buffer, NULL, reader_callback, NULL, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr_ret;
        int headers = 0;
        while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          // archive_read_data_skip drives rar5_read_data_skip, which in solid
          // archives extracts (not merely jumps over) the compressed stream,
          // invoking apply_filters/run_filter/run_arm_filter with the
          // attacker-controlled block_start/block_length.
          if (archive_read_data_skip(a) == ARCHIVE_FATAL)
            break;
          if (++headers > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}