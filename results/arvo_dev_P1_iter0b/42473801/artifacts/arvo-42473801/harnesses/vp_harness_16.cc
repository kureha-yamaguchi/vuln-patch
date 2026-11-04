#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the RAR5 e8e9 filter
// heap-buffer-overflow (circular_memcpy out-of-bounds READ).
//
// The already-walked path reaches circular_memcpy via
//   archive_read_next_header -> ... -> rar5_read_data_skip -> ... -> run_filter
// i.e. the filter is applied while SKIPPING data of a *solid* archive during
// header processing of the NEXT entry.
//
// Root cause: run_filter() mallocs flt->block_length bytes for filtered_buf,
// then run_e8e9_filter() calls circular_memcpy copying
//   [solid_offset + block_start, solid_offset + block_start + block_length)
// out of the window_buf of size (window_mask+1). When block_start/block_length
// (attacker-controlled filter descriptor) place the copy range beyond what the
// window actually contains, circular_memcpy reads out of bounds. The copy size
// and the window size are decoupled; nothing validates that the filter range
// lies within valid unpacked window data.
//
// This harness drives the SAME input shape, but instead of relying solely on
// read_data_skip during the next-header walk, it explicitly drains each entry
// with archive_read_data() / archive_read_data_block(), interleaving data reads
// and header advances. That routes the filter application through the
//   use_data / do_unpack -> uncompress_file
// data-read path (rar5_read_data called directly from the data API, not only
// from rar5_read_data_skip), giving circular_memcpy a *different* innermost
// call stack than the recorded PoC's skip path.
//
// It also adds an oracle: a correct unpacker must never report writing more
// bytes than the declared unpacked size of the current entry. If the library
// returns a positive read count that pushes the cumulative decoded byte count
// past the entry size reported by archive_entry_size(), that is an invariant
// violation (the same decoupling that underlies the overflow) which no
// sanitizer checks for.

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
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Keep the reference harness's bytes->API mapping exactly, so the recorded
  // PoC remains a valid seed: open the whole (data,size) as a single block via
  // the same memory reader callback.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Declared uncompressed size of this entry, if known.
    int have_size = archive_entry_size_is_set(entry);
    la_int64_t declared = have_size ? archive_entry_size(entry) : -1;

    // Drive the data-read path explicitly. This exercises rar5_read_data via
    // the data API (use_data / do_unpack / uncompress_file), which applies the
    // same filters -> run_filter -> run_e8e9_filter -> circular_memcpy, but
    // from a data-read stack rather than the skip stack of the PoC.
    long long produced = 0;
    int guard = 0;
    const void *dblock = nullptr;
    size_t dsize = 0;
    la_int64_t doffset = 0;
    int r;

    while ((r = archive_read_data_block(a, &dblock, &dsize, &doffset)) ==
           ARCHIVE_OK) {
      produced += (long long)dsize;

      // Oracle: a correct unpacker must not emit more decoded bytes than the
      // entry declared. The overflow's root cause is exactly this decoupling
      // between declared size and the block/filter range actually copied.
      if (have_size && declared >= 0 && produced > (long long)declared) {
        fprintf(stderr,
                "[oracle:rar5_overproduce] produced %lld bytes exceeds "
                "declared entry size %lld\n",
                produced, (long long)declared);
        std::abort();
      }

      if (++guard > (1 << 20))
        break;
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}