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

// Open a fresh archive object over the same bytes. All filters/formats on,
// mirroring the reference harness' bytes-to-API mapping (raw data+size, no
// re-encoding), so the recorded PoC remains a valid seed.
struct archive *open_archive(Buffer *buffer) {
  struct archive *a = archive_read_new();
  if (!a) return nullptr;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  if (archive_read_open(a, buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return nullptr;
  }
  return a;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // ---------------------------------------------------------------------------
  // PASS 1: drive the SAME input shape through a DIFFERENT call sequence than
  // the reference harness. Instead of the read_next_header -> read_data loop,
  // we deliberately force the *skip* path: we call archive_read_next_header,
  // then immediately request the NEXT header without consuming the data. For
  // RAR5 solid archives this routes through rar5_read_data_skip ->
  // rar5_read_data -> ... -> run_filter -> run_e8e9_filter, i.e. the exact
  // crash region but reached via the implicit skip triggered by
  // _archive_read_next_header2 (archive_read_data_skip), a different innermost
  // stack than the explicit archive_read_data() path the first harness walks.
  // ---------------------------------------------------------------------------
  {
    Buffer buffer = {data, size};
    struct archive *a = open_archive(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int hdr_count = 0;
      // Keep requesting headers without ever reading data. Each call forces
      // the previous entry's unconsumed data to be skipped (extracted &
      // discarded for solid archives), exercising the filter apply path.
      while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++hdr_count > 4096) break;  // bound runaway loops
      }
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // PASS 2: ORACLE pass. Re-open the same bytes and drive the ordinary
  // read_data path, but add a check no sanitizer performs: for any correct
  // unpacker, the per-entry offset reported by archive_read_data_block() must
  // be monotonically non-decreasing and must never exceed the entry's declared
  // uncompressed size. The RAR5 filter machinery (circular_memcpy /
  // run_e8e9_filter / push_window_data) computes write offsets from
  // flt->block_start + flt->block_length against a window of fixed size; if
  // those offsets wrap or run past the declared size WITHOUT touching an ASan
  // redzone (e.g. because the window_buf happens to be large enough but the
  // logical bookkeeping is wrong), ASan stays silent while the output stream
  // is corrupt. That logical corruption is exactly the sibling of the reported
  // heap-overflow: the same unchecked block_start/block_length arithmetic, one
  // step before it becomes an OOB access.
  // ---------------------------------------------------------------------------
  {
    Buffer buffer = {data, size};
    struct archive *a = open_archive(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int hdr_count = 0;
      while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++hdr_count > 4096) break;

        // Declared uncompressed size, if the library knows it.
        int have_size = archive_entry_size_is_set(entry);
        int64_t declared = have_size ? archive_entry_size(entry) : -1;

        const void *block = nullptr;
        size_t block_len = 0;
        int64_t block_off = 0;
        int64_t prev_end = 0;      // end offset of previous block
        int64_t max_seen_end = 0;  // high-water mark of produced bytes
        int rr;
        int iter = 0;

        while ((rr = archive_read_data_block(a, &block, &block_len,
                                             &block_off)) == ARCHIVE_OK) {
          if (++iter > 1 << 20) break;  // safety bound

          // Offsets returned to a consumer must be non-negative.
          if (block_off < 0) {
            fprintf(stderr,
                    "[oracle:rar5_block_offset] negative output offset %lld\n",
                    (long long)block_off);
            std::abort();
          }

          // Offsets must not regress: a filter writing to an earlier window
          // position than already emitted indicates the solid_offset /
          // block_start bookkeeping underflowed (the same arithmetic that
          // feeds circular_memcpy's start/end).
          if (block_off < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5_block_monotonic] output offset regressed: "
                    "off=%lld < prev_end=%lld\n",
                    (long long)block_off, (long long)prev_end);
            std::abort();
          }

          // The end of this block must not exceed the declared entry size.
          // run_filter/push_data_ready advance last_write_ptr by
          // flt->block_length with no upper bound against unpacked_size here;
          // a block that claims to produce bytes past the declared size is
          // the logical precursor to the heap overflow.
          int64_t end = block_off + (int64_t)block_len;
          if (end < block_off) {
            fprintf(stderr,
                    "[oracle:rar5_block_wrap] output block end overflowed: "
                    "off=%lld len=%zu\n",
                    (long long)block_off, block_len);
            std::abort();
          }
          if (have_size && declared >= 0 && end > declared) {
            fprintf(stderr,
                    "[oracle:rar5_block_oversize] produced bytes past "
                    "declared size: end=%lld declared=%lld\n",
                    (long long)end, (long long)declared);
            std::abort();
          }

          prev_end = end;
          if (end > max_seen_end) max_seen_end = end;
        }

        if (rr == ARCHIVE_FATAL) break;
      }
      archive_read_free(a);
    }
  }

  return 0;
}