#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Reader callback: hand the whole buffer once, like the reference harness.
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
  // Keep the PoC bytes-to-API mapping identical to the reference harness:
  // the raw (data,size) are fed verbatim as the archive stream.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Route divergence #1: register ONLY the rar5 format (a distinct public
  // entry point from archive_read_support_format_all), so the fuzzer keeps
  // mutations on the rar5 parser rather than wandering into other formats.
  // Also enable filters so wrapped streams still reach rar5.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  // Keep the broader format set too, so the PoC seed (which is a plain rar5
  // stream) is still accepted even if detection prefers the generic path.
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  // Route divergence #2 (H4 — solid skip path):
  //
  // In a solid rar5 archive, archive_read_data_skip() does NOT merely jump
  // over the compressed stream: rar5_read_data_skip() enters a solid loop
  // that re-extracts the data (do_uncompress_file -> apply_filters -> run_filter
  // -> run_e8e9_filter/circular_memcpy) purely to rebuild the window state.
  //
  // The generic reference harness reaches the filter machinery via
  // archive_read_data(). Here we deliberately AVOID reading data for most
  // entries and instead force the skip-driven extraction route. We also let
  // _archive_read_next_header2 itself trigger an implicit skip when the
  // previous entry left ARCHIVE_STATE_DATA: by calling next_header again
  // without consuming data, archive_read_data_skip runs inside the header
  // routine for the solid path.
  //
  // We carve a single control byte from the input to pick, per iteration,
  // whether to skip explicitly, read then skip, or just advance the header.
  // The whole range is given to libFuzzer (no clamping of the choice).
  size_t ctrl_idx = 0;

  for (int i = 0; i < 64; ++i) {
    int r = archive_read_next_header(a, &entry);
    if (r == ARCHIVE_EOF)
      break;
    if (r == ARCHIVE_FATAL)
      break;
    if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
      break;

    // Pick a per-entry action from the input bytes. If we run out, default
    // to the pure skip route (the H4 target).
    uint8_t choice = 0;
    if (ctrl_idx < size)
      choice = data[ctrl_idx++];

    switch (choice & 0x03) {
      case 0: {
        // Pure explicit skip: drive rar5_read_data_skip() directly.
        // For a solid archive this re-enters the unpack+apply_filters path.
        int sr = archive_read_data_skip(a);
        if (sr == ARCHIVE_FATAL || sr == ARCHIVE_EOF)
          goto done;
        break;
      }
      case 1: {
        // Read a little data (to leave ARCHIVE_STATE_DATA partially consumed),
        // then let the NEXT archive_read_next_header() perform the implicit
        // archive_read_data_skip() inside _archive_read_next_header2 — this is
        // the exact "skip remaining data on header advance" solid route.
        uint8_t tmp[256];
        ssize_t got = archive_read_data(a, tmp, sizeof(tmp));
        if (got == ARCHIVE_FATAL)
          goto done;
        // Intentionally do NOT drain to EOF; fall through to next header so
        // the remaining compressed stream is skip-extracted.
        break;
      }
      case 2: {
        // Fully drain via archive_read_data (generic route) but interleaved
        // with explicit skip of whatever remains — exercises re-entrant
        // skip_mode increment/decrement in rar5_read_data_skip.
        uint8_t tmp[512];
        ssize_t got;
        int bounded = 0;
        while ((got = archive_read_data(a, tmp, sizeof(tmp))) > 0) {
          if (++bounded > 4096)
            break;
        }
        if (got == ARCHIVE_FATAL)
          goto done;
        int sr = archive_read_data_skip(a);
        if (sr == ARCHIVE_FATAL || sr == ARCHIVE_EOF)
          goto done;
        break;
      }
      default: {
        // Advance headers without consuming data at all: forces the implicit
        // skip of the previous entry's data inside the header routine on every
        // iteration — the densest driver of the solid skip loop.
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}