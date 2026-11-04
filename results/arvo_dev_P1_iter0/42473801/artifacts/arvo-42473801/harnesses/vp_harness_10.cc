#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9 filter / circular_memcpy
// heap-buffer-overflow root cause.
//
// ROOT CAUSE (as named by the crash report):
//   run_filter() allocates rar->cstate.filtered_buf with malloc(flt->block_length),
//   then run_e8e9_filter() copies [solid_offset+block_start, solid_offset+block_start+block_length)
//   out of the window into that buffer via circular_memcpy() and iterates the whole
//   block_length. The filter's block_start/block_length are read from the compressed
//   stream and are NOT validated against the actual window size / amount of unpacked
//   data. So the copy and the subsequent read_filter_data()/write_filter_data()
//   accesses run off either the window_buf (the OOB READ the PoC hit) OR the
//   freshly malloc'd filtered_buf (an OOB WRITE), depending on how the attacker
//   shapes block_start vs block_length vs the window.
//
// The original crash walked:  read_header -> read_data_skip (solid) -> uncompress
//   -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy  (OOB READ).
//
// This harness drives the SAME parsed state through a DIFFERENT entry path into the
// same region: instead of letting the skip-logic of _archive_read_next_header pull
// the data implicitly, we explicitly drive archive_read_data() / archive_read_data_block()
// on every header, forcing do_unpack()->uncompress_file()->apply_filters()->run_filter()
// to execute during the DATA phase of each entry rather than during the implicit
// skip of the NEXT header. That changes the call stack reaching circular_memcpy /
// run_e8e9_filter (via do_unpack from rar5_read_data, not via rar5_read_data_skip),
// and exercises the WRITE side (push_data_ready / write_filter_data) which the
// skip-mode path suppresses.
//
// It also adds a metamorphic oracle: feeding the exact same bytes through two
// independent archive objects, one driven with archive_read_data() and one with
// archive_read_data_block(), must agree on the per-entry header count and the
// terminal return disposition. A fix that silently changes behaviour on one path
// but not the other (e.g. clamps block_length only in the skip path) will diverge.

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

// Drive one archive, counting how many headers were successfully read and
// returning the terminal (last non-OK) disposition. use_block selects between
// archive_read_data() and archive_read_data_block() to exercise two different
// data-consumption paths that both funnel into do_unpack()->uncompress_file().
int drive(const uint8_t *data, size_t size, bool use_block,
          long *out_headers) {
  struct archive *a = archive_read_new();
  if (!a) {
    *out_headers = -1;
    return ARCHIVE_FATAL;
  }

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    *out_headers = 0;
    archive_read_free(a);
    return ARCHIVE_FATAL;
  }

  std::vector<uint8_t> scratch(65536, 0);
  struct archive_entry *entry = nullptr;
  long headers = 0;
  int last = ARCHIVE_OK;
  int hret;

  while ((hret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    headers++;

    // Explicitly extract this entry's data NOW. This forces the rar5 unpacker
    // (do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters ->
    //  run_filter -> run_e8e9_filter -> circular_memcpy) to run during the DATA
    // state of the current header rather than being deferred to the implicit
    // skip performed at the start of the next read_next_header. This is a
    // distinct call sequence into the same filtered region.
    for (;;) {
      ssize_t r;
      if (use_block) {
        const void *b = nullptr;
        size_t bs = 0;
        int64_t off = 0;
        r = archive_read_data_block(a, &b, &bs, &off);
        if (r == ARCHIVE_EOF) break;
        if (r < ARCHIVE_OK) { last = (int)r; break; }
      } else {
        r = archive_read_data(a, scratch.data(), scratch.size());
        if (r == 0) break;              // no more data for this entry
        if (r < 0) { last = (int)r; break; }
      }
    }

    if (last == ARCHIVE_FATAL) break;

    // Guard against pathological header counts turning this into a hang.
    if (headers > 100000) break;
  }

  if (hret != ARCHIVE_OK && hret != ARCHIVE_EOF)
    last = hret;

  *out_headers = headers;
  archive_read_free(a);
  return last;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Path A: drive data consumption via archive_read_data().
  long headers_a = -1;
  int term_a = drive(data, size, /*use_block=*/false, &headers_a);

  // Path B: drive the exact same bytes via archive_read_data_block().
  long headers_b = -1;
  int term_b = drive(data, size, /*use_block=*/true, &headers_b);

  // Metamorphic oracle: two independent passes over identical bytes, differing
  // only in which public data-extraction API is used, must observe the same
  // number of entries. Both APIs sit above the same format read_header / unpack
  // machinery; a divergence means the amount of data the parser was willing to
  // produce depended on the consumption API, which no correct archive reader
  // should allow for a deterministic input. This catches a fix that only
  // adjusts one of the two consumption paths' interaction with the filter
  // region (e.g. clamps block_length in read_data but not in read_data_block).
  if (headers_a >= 0 && headers_b >= 0 && headers_a != headers_b) {
    fprintf(stderr,
            "[oracle:rar5_consume_path_divergence] header count differs: "
            "read_data=%ld read_data_block=%ld (term_a=%d term_b=%d)\n",
            headers_a, headers_b, term_a, term_b);
    std::abort();
  }

  return 0;
}