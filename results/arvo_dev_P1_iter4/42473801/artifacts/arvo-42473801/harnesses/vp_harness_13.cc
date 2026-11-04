#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// ---- Chunked reader callback: distinct from the reference single-shot reader
// and from archive_read_open_memory. Serves the buffer in pieces so the RAR5
// read-ahead / consume machinery is exercised across block boundaries, which
// is a different route into the parser than a single contiguous buffer. ----
struct ChunkBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;
};

static ssize_t chunk_reader(struct archive *a, void *client_data,
                            const void **block) {
  (void)a;
  ChunkBuffer *cb = reinterpret_cast<ChunkBuffer *>(client_data);
  if (cb->pos >= cb->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = cb->len - cb->pos;
  size_t n = cb->chunk;
  if (n == 0) n = remaining;
  if (n > remaining) n = remaining;
  *block = cb->buf + cb->pos;
  cb->pos += n;
  return (ssize_t)n;
}

// RAR5 fixed signature.
static const uint8_t RAR5_SIG[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

// Append a RAR5 base block with the given CRC-less header bytes. The library
// verifies a CRC32 over the header, so to keep this fast and to let the fuzzer
// own the meaningful fields we just hand the whole fuzzed remainder to the
// parser raw -- the fuzzer will discover CRC-consistent mutations from the PoC
// seed, which is already a valid solid-archive-with-filters file.
//
// We frame the input so execution starts inside the RAR5 dialect: emit the
// fixed signature, then splice the fuzz bytes straight after it. The PoC itself
// begins with this signature, so passing it through unchanged (after our own
// leading signature copy is suppressed when the payload already carries one)
// keeps the seed valid. To avoid double signatures corrupting the seed, we only
// prepend a signature when the payload does not already start with one.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve a control byte for the reader chunk size so the fuzzer can vary how
  // the stream is fragmented across read_ahead boundaries (affects when the
  // filter block range is seen relative to window fill state).
  size_t chunk = (size_t)data[0];
  if (chunk == 0) chunk = 64;

  // Build the archive image. If the payload already begins with the RAR5
  // signature (as the PoC does), use it verbatim so the seed stays valid.
  // Otherwise frame it with the signature so the fuzzer starts in-dialect.
  std::vector<uint8_t> image;
  bool has_sig = (size >= sizeof(RAR5_SIG)) &&
                 memcmp(data, RAR5_SIG, sizeof(RAR5_SIG)) == 0;
  if (has_sig) {
    image.assign(data, data + size);
  } else {
    image.reserve(size + sizeof(RAR5_SIG));
    image.insert(image.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
    // Skip our control byte so it does not corrupt the header stream.
    image.insert(image.end(), data + 1, data + size);
  }

  // ---- Pass 1: new route. Chunked reader + externally-owned entry via
  // archive_read_next_header2 + explicit archive_read_data_block draining.
  // This drives the HEAD_SERVICE / HEAD_FILE records through
  // rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter
  // -> circular_memcpy along a fragmented-input path distinct from the
  // contiguous archive_read_open_memory route the earlier harnesses used.
  struct archive *a = archive_read_new();
  if (!a) return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  ChunkBuffer cb;
  cb.buf = image.data();
  cb.len = image.size();
  cb.pos = 0;
  cb.chunk = chunk;

  if (archive_read_open(a, &cb, nullptr, chunk_reader, nullptr) == ARCHIVE_OK) {
    struct archive_entry *entry = archive_entry_new();
    if (entry) {
      int hdr;
      int guard = 0;
      while ((hdr = archive_read_next_header2(a, entry)) == ARCHIVE_OK) {
        // Drain via the data_block interface (a different public entry than
        // archive_read_data used by the reference harness) so the solid
        // extract-and-dispose filter path is forced to run.
        const void *blk;
        size_t blen;
        la_int64_t boff;
        int dr;
        int inner = 0;
        while ((dr = archive_read_data_block(a, &blk, &blen, &boff)) ==
               ARCHIVE_OK) {
          if (++inner > 4096) break;
        }
        (void)dr;
        archive_entry_clear(entry);
        if (++guard > 4096) break;
      }
      archive_entry_free(entry);
    }
  }
  archive_read_free(a);

  // ---- Pass 2: metamorphic / idempotence oracle. Parse the exact same image
  // a second time through a contiguous reader but ONLY read headers (no data
  // extraction). For a correct parser, the number of successfully returned
  // headers before a terminal (EOF/FATAL) must not depend on whether the
  // caller drained the data between headers -- header count is a property of
  // the container structure, not of data consumption. If the header-only walk
  // and a header+skip walk disagree on how many headers they return, that
  // signals the parser's header advancement depends on filter/data side
  // effects, which is exactly the class of state confusion that the unchecked
  // filter range can induce. We only assert when neither walk hit a hard
  // fault, to avoid false positives on inputs the library legitimately
  // rejects.
  auto count_headers = [&](bool do_skip) -> long {
    struct archive *b = archive_read_new();
    if (!b) return -2;
    archive_read_support_filter_all(b);
    archive_read_support_format_rar5(b);
    ChunkBuffer bb;
    bb.buf = image.data();
    bb.len = image.size();
    bb.pos = 0;
    bb.chunk = 0;  // contiguous
    long n = -2;
    if (archive_read_open(b, &bb, nullptr, chunk_reader, nullptr) ==
        ARCHIVE_OK) {
      struct archive_entry *e;
      n = 0;
      int hdr;
      int guard = 0;
      bool fatal = false;
      while ((hdr = archive_read_next_header(b, &e)) == ARCHIVE_OK) {
        ++n;
        if (do_skip) {
          int sr = archive_read_data_skip(b);
          if (sr == ARCHIVE_FATAL) {
            fatal = true;
            break;
          }
        }
        if (++guard > 4096) break;
      }
      if (hdr == ARCHIVE_FATAL) fatal = true;
      if (fatal) n = -1;  // terminal fault -> do not compare
    }
    archive_read_free(b);
    return n;
  };

  long n_noskip = count_headers(false);
  long n_skip = count_headers(true);

  if (n_noskip >= 0 && n_skip >= 0 && n_noskip != n_skip) {
    // Both walks completed without a hard fault yet disagreed on the header
    // count. A correct RAR5 parser advances headers identically whether or not
    // per-entry data is skipped; disagreement means header advancement is
    // coupled to filter/data processing state -- a sibling of the unchecked
    // filter-range confusion.
    fprintf(stderr,
            "[oracle:rar5-header-skip-divergence] headers(no-skip)=%ld "
            "headers(skip)=%ld disagree\n",
            n_noskip, n_skip);
    std::abort();
  }

  return 0;
}