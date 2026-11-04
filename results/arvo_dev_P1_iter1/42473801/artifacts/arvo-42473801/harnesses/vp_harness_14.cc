#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Root cause: run_e8e9_filter / circular_memcpy read from window_buf using
// solid_offset + flt->block_start + flt->block_length without validating that
// this range is actually covered by (and bounded by) the allocated window.
// The filter's block_start/block_length come from attacker-controlled filter
// descriptors in the compressed stream; apply_filters() only checks
// write_ptr vs block_start/block_length, not the window allocation itself.
//
// Rather than re-driving the same read_next_header + read_data loop (which
// re-finds the known __asan_memcpy overflow before anything else), this
// harness routes the SAME rar5 input shape through a DIFFERENT API-call
// sequence and adds metamorphic / invariant oracles that fire where no
// sanitizer does:
//
//   (1) We open the archive TWICE with two independent archive objects fed
//       identical bytes, and drive them through *different* data-consumption
//       APIs: one uses archive_read_data(), the other uses
//       archive_read_data_block(). Both exercise the rar5 filter path
//       (do_unpack -> uncompress_file -> apply_filters -> run_filter ->
//       run_e8e9_filter -> circular_memcpy), but via distinct call graphs
//       (archive_read_data vs archive_read_data_block), so the stack to the
//       fault differs from the already-walked path.
//
//   (2) Oracle: the two independent decodes of identical input must agree on
//       the per-entry terminal read status. A correct, deterministic decoder
//       cannot have entry N succeed-to-EOF in one run and FATAL in the other
//       for the same bytes. Divergence => state-dependent / uninitialized
//       behaviour in the filter region -> [oracle:rar5_determinism].
//
//   (3) Oracle: when the header advertises an entry size, the number of bytes
//       actually produced by the filter/unpacker path must never exceed the
//       declared size. run_filter writes filtered_buf of flt->block_length
//       and pushes it to the user; if the filter block overruns the declared
//       file, that is the same over-read root cause surfacing as an
//       over-production -> [oracle:rar5_oversize].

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

// Drive one archive object through read_next_header, then drain the entry
// data using the selected consumption mode. Returns a compact per-entry
// terminal-status fingerprint accumulated across all entries, and reports
// oversize violations via the oracle.
//
// mode 0: archive_read_data()
// mode 1: archive_read_data_block()
static unsigned long drive(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  unsigned long fingerprint = 1469598103u; // FNV-ish seed
  struct archive_entry *entry;
  int header_guard = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_guard > 4096)
      break;

    int size_is_set = archive_entry_size_is_set(entry);
    la_int64_t declared = size_is_set ? archive_entry_size(entry) : -1;

    la_int64_t produced = 0;
    int terminal = ARCHIVE_OK;
    int read_guard = 0;

    if (mode == 0) {
      // Consume via archive_read_data() into a fixed buffer.
      static const size_t kBuf = 4096;
      std::vector_free_helper:
      ;
      char *tmp = (char *)malloc(kBuf);
      if (!tmp) {
        terminal = ARCHIVE_FATAL;
      } else {
        ssize_t r;
        while ((r = archive_read_data(a, tmp, kBuf)) > 0) {
          produced += r;
          if (++read_guard > 1u << 20) {
            terminal = ARCHIVE_FATAL;
            break;
          }
        }
        if (read_guard <= (1u << 20))
          terminal = (int)r;
        free(tmp);
      }
    } else {
      // Consume via archive_read_data_block() -- a different public API that
      // routes into the same rar5 do_unpack/uncompress_file/filter region
      // through a distinct call path.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int r;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        produced += (la_int64_t)blk_sz;
        if (++read_guard > (1 << 20)) {
          r = ARCHIVE_FATAL;
          break;
        }
      }
      terminal = r; // ARCHIVE_EOF on clean end, or error code
    }

    // Oracle (2): produced bytes must not exceed the declared entry size.
    // A correct unpacker/filter cannot emit more content than the file
    // claims to hold; exceeding it is the over-read root cause showing up
    // as over-production from run_filter's filtered_buf push.
    if (size_is_set && declared >= 0 && produced > declared) {
      fprintf(stderr,
              "[oracle:rar5_oversize] entry produced %lld bytes but declared "
              "size is %lld (mode=%d)\n",
              (long long)produced, (long long)declared, mode);
      std::abort();
    }

    // Fold terminal status + size-set flag into a stable fingerprint.
    unsigned long token =
        (unsigned long)((terminal & 0xff) | ((size_is_set & 1) << 8));
    fingerprint = (fingerprint ^ token) * 16777619u;
  }

  archive_read_free(a);
  return fingerprint;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Two independent decodes of the identical input through different
  // consumption APIs. Both reach the rar5 filter region; neither re-uses the
  // exact call graph of the already-covered archive_read_data-only loop in
  // isolation because they run as a correlated pair and are compared.
  unsigned long fp_data = drive(data, size, 0);
  unsigned long fp_block = drive(data, size, 1);

  // Oracle (1): determinism across the two decode strategies. The set of
  // entries and whether each one terminated via EOF vs a specific error must
  // be identical for identical bytes; a mismatch indicates state carried over
  // or filter behaviour that depends on buffering granularity -- a symptom of
  // the under-validated window/filter bounds in the crash region.
  //
  // We only compare the *existence and terminal disposition* pattern, which
  // is API-independent for a correct decoder. (Byte counts can legitimately
  // differ in grouping but not in whether an entry EOFs vs FATALs.)
  if (fp_data != fp_block) {
    fprintf(stderr,
            "[oracle:rar5_determinism] decode disposition diverged between "
            "archive_read_data (0x%lx) and archive_read_data_block (0x%lx)\n",
            fp_data, fp_block);
    std::abort();
  }

  return 0;
}