#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader that hands the whole buffer in one shot, matching the
// reference harness's bytes-to-API mapping so the recorded PoC stays valid.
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

// RAR5 8-byte signature.
static const uint8_t rar5_sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Build a RAR5 container in-harness so the fuzzer starts inside the right
  // dialect. We prepend the fixed signature if the fuzz input doesn't already
  // carry one, which lets the library take the rar5 branch immediately and
  // lets mutations of the filter-range bytes flow into run_arm_filter via the
  // HEAD_SERVICE / solid extraction path.
  std::vector<uint8_t> input;
  input.reserve(size + sizeof(rar5_sig));

  bool has_sig = (size >= sizeof(rar5_sig) &&
                  memcmp(data, rar5_sig, 4) == 0);

  if (!has_sig) {
    // Splice the fixed RAR5 magic/version header, then the fuzz bytes carry
    // the HEAD_MAIN/HEAD_FILE/HEAD_SERVICE blocks and the filter descriptors
    // (block_start / block_length / filter type) that this harness wants the
    // fuzzer to own. Do not clamp those fields.
    input.insert(input.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
  }
  input.insert(input.end(), data, data + size);

  // --- Route A: rar5-only format, driven via archive_read_data_block ---
  // This uses a different public entry point (archive_read_data_block) and a
  // narrower format registration (rar5 only) than the reference harness, while
  // still reaching apply_filters -> run_filter -> run_arm_filter for a
  // FILTER_ARM descriptor whose block_start/block_length exceed the window.
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Narrow registration: only rar5 + raw filter passthrough. This forces
      // the parse down the rar5 path and keeps per-input work small.
      archive_read_support_filter_none(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {input.data(), input.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        // Walk headers. HEAD_SERVICE entries route through process_head_service
        // -> rar5_read_data_skip (the sibling caller), while HEAD_FILE entries
        // route through process_base_block. In a solid archive both drive the
        // extract-while-skipping path into apply_filters.
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          const void *block;
          size_t blen;
          la_int64_t off;
          // Use archive_read_data_block (distinct from the reference
          // harness's archive_read_data) to pull the decompressed/filtered
          // data, exercising the use_data / do_unpack sizing path.
          int r;
          int guard = 0;
          while ((r = archive_read_data_block(a, &block, &blen, &off)) ==
                 ARCHIVE_OK) {
            if (++guard > 4096) break;  // bound per-input work
          }
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // --- Route B: re-drive the same bytes with a full format set but using the
  // header2 entry point and an explicit skip, so solid archives take the
  // rar5_read_data_skip extraction path for the following entry. This gives
  // the fuzzer a second, differently-ordered way into apply_filters. ---
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {input.data(), input.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = archive_entry_new();
        if (entry) {
          int steps = 0;
          while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
            // Deliberately skip the data for this entry. In a solid archive,
            // archive_read_data_skip forces extraction (rar5_read_data_skip)
            // which sets up the window state and drives apply_filters ->
            // run_filter -> run_arm_filter for any FILTER_ARM descriptor with
            // an out-of-range block_start/block_length.
            int sr = archive_read_data_skip(a);
            if (sr == ARCHIVE_FATAL || sr == ARCHIVE_EOF)
              break;
            if (++steps > 256) break;
          }
          archive_entry_free(entry);
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}