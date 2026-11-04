#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader that hands out the whole buffer once, like the reference.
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
  // We take two routes with the SAME fuzzed bytes:
  //
  //  Route A (the anchor dialect): we hand the raw fuzzed RAR5 stream to the
  //  library and drive extraction with archive_read_data_skip() instead of
  //  archive_read_data(). In a solid RAR5 archive, archive_read_data_skip ->
  //  rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file ->
  //  do_uncompress_file -> apply_filters -> run_filter, which is exactly the
  //  region this harness targets (H4: run_filter / filter block_length). This
  //  is a route no accepted harness drives: archive_read_data_skip is the
  //  "not yet exercised" public entry point.
  //
  //  Route B: we splice the recorded PoC-style RAR5 scaffold's filter
  //  block_length-controlling bytes out of the fuzz input so libFuzzer's
  //  mutations land directly on the var-int fields that size run_filter's
  //  malloc(block_length) and the circular_memcpy range. We feed the (possibly
  //  mangled) stream back through the same skip-driven path.
  //
  // The PoC seed itself maps 1:1 to Route A (whole input = archive bytes),
  // so it remains a valid trigger seed.

  if (size < 8)
    return 0;

  // ---- Route A: anchor. Raw fuzzed bytes as a RAR5 stream, driven by skip. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr;
        int iters = 0;
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK &&
               iters++ < 64) {
          // Drive the solid-archive extraction path WITHOUT reading data:
          // this exercises rar5_read_data_skip -> ... -> apply_filters ->
          // run_filter, the under-fuzzed route.
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---- Route B: mutate the filter block_length-bearing region, re-drive. ----
  // We don't know the exact offset of the filter descriptor's var-int inside
  // the stream, so instead of fabricating a whole container (which would drift
  // from the PoC dialect), we let the fuzzer own a small "mutation descriptor"
  // carved from the TAIL of the input, and apply it to a COPY of the stream.
  // This keeps the head bytes (magic / HEAD_MAIN / HEAD_FILE scaffold) intact
  // so the library still enters the rar5 reader, while giving libFuzzer a
  // direct handle on an interior byte run that feeds block_length/block_start.
  {
    // Carve a mutation descriptor from the last 4 bytes.
    const size_t desc = 4;
    if (size <= desc + 8)
      return 0;

    const uint8_t *p = data + size - desc;
    size_t body_len = size - desc;

    // Where to poke, and with what high-bit-set var-int continuation bytes.
    size_t off = (size_t)p[0] << 8 | (size_t)p[1];
    uint8_t patch0 = p[2];
    uint8_t patch1 = p[3];

    std::vector<uint8_t> copy(data, data + body_len);

    if (body_len >= 2) {
      // Keep the first ~40 bytes (magic + headers) untouched so we stay in
      // the rar5 dialect; perturb an interior byte pair that may be a filter
      // descriptor var-int (block_start / block_length). Var-ints use the
      // high bit as a continuation flag, so setting it to 0x80|... stretches
      // the encoded length value the parser accepts into run_filter.
      size_t safe_head = body_len > 48 ? 40 : (body_len / 2);
      size_t region = body_len - safe_head;
      if (region >= 2) {
        size_t i = safe_head + (off % (region - 1));
        copy[i] = (uint8_t)(0x80 | (patch0 & 0x7f));
        copy[i + 1] = patch1;
      }
    }

    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {copy.data(), copy.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr;
        int iters = 0;
        // Alternate between skip-driven extraction and block reads so both
        // the rar5_read_data_skip path and the do_unpack/apply_filters path
        // get the mutated block_length.
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK &&
               iters++ < 64) {
          if (iters & 1) {
            if (archive_read_data_skip(a) == ARCHIVE_FATAL)
              break;
          } else {
            const void *b = NULL;
            size_t s = 0;
            la_int64_t o = 0;
            int r;
            int inner = 0;
            while ((r = archive_read_data_block(a, &b, &s, &o)) == ARCHIVE_OK &&
                   inner++ < 256)
              ;
            if (r == ARCHIVE_FATAL)
              break;
          }
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}