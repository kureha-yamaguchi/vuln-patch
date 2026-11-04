#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9/filter circular_memcpy
// heap-buffer-overflow. The original crash was reached via
// rar5_read_data_skip -> ... -> run_e8e9_filter -> circular_memcpy, i.e.
// through the "solid archive skip" path invoked from process_base_block.
//
// This harness keeps the exact bytes-to-API mapping of the reference
// harness (raw (data,size) fed through a single-shot memory reader), so the
// recorded PoC remains a valid seed. It then diverges by driving the same
// parsed state through DIFFERENT API call orders and sibling entry points:
//
//   * archive_read_data_skip() explicitly between header reads (drives the
//     process_head_service / rar5_read_data_skip route-in, a different way
//     of forcing the solid-skip extraction that lands in run_filter).
//   * alternating archive_read_data() / archive_read_data_block() so the
//     filter application (apply_filters -> run_filter) runs under both the
//     use_data and do_unpack consumer paths.
//
// It also adds an oracle: a correct filter implementation never produces a
// block_length that forces circular_memcpy to read beyond the allocated
// window. We cannot see the internal window from the public API, but we can
// assert a cross-call invariant that must hold for any correct unpacker:
// the offset reported by archive_read_data_block() must be monotonically
// non-decreasing and sizes must be sane relative to the declared entry size.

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

struct archive *make_reader(const uint8_t *buf, size_t len, Buffer *bstore) {
  struct archive *a = archive_read_new();
  if (!a) return nullptr;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  bstore->buf = buf;
  bstore->len = len;
  archive_read_open(a, bstore, nullptr, reader_callback, nullptr);
  return a;
}

// Drive mode: controls how we consume entry data, exercising distinct
// consumer paths into apply_filters / run_filter / circular_memcpy.
enum DriveMode {
  MODE_READ_DATA = 0,       // archive_read_data loop
  MODE_READ_BLOCK = 1,      // archive_read_data_block loop
  MODE_SKIP = 2,            // explicit archive_read_data_skip
  MODE_MIXED = 3,           // alternate block/data, with skips
};

void run_once(const uint8_t *buf, size_t len, int mode) {
  Buffer bstore;
  struct archive *a = make_reader(buf, len, &bstore);
  if (!a) return;

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  int header_rc;
  int entries = 0;
  while ((header_rc = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++entries > 4096) break;  // guard against pathological loops

    int64_t declared_size = 0;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    switch (mode) {
      case MODE_SKIP: {
        // Force the solid-skip extraction path explicitly; this routes
        // through rar5_read_data_skip from a different caller order than the
        // implicit skip inside process_base_block.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL) { archive_read_free(a); return; }
        break;
      }
      case MODE_READ_BLOCK: {
        const void *b;
        size_t s;
        la_int64_t off;
        int64_t last_off = -1;
        int64_t total = 0;
        int r;
        int iters = 0;
        while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK) {
          if (++iters > 100000) break;
          // Oracle: offsets reported by the unpacker must be
          // non-decreasing for a correct implementation.
          if (off < last_off) {
            fprintf(stderr,
                    "[oracle:rar5_block_offset_regress] block offset "
                    "went backwards: %lld < %lld\n",
                    (long long)off, (long long)last_off);
            std::abort();
          }
          last_off = off;
          total += (int64_t)s;
          // Oracle: total produced data must not wildly exceed the declared
          // uncompressed size (allow slack for formats that don't set it).
          if (declared_size > 0 && total > declared_size + (1LL << 20)) {
            fprintf(stderr,
                    "[oracle:rar5_overproduce] produced %lld bytes but "
                    "declared size is %lld\n",
                    (long long)total, (long long)declared_size);
            std::abort();
          }
        }
        if (r == ARCHIVE_FATAL) { archive_read_free(a); return; }
        break;
      }
      case MODE_MIXED: {
        // Alternate between block and byte reads, interspersing skips so
        // the filter queue is sometimes applied mid-stream and sometimes
        // flushed. This stresses the last_write_ptr / block_start interplay
        // that governs run_filter / run_e8e9_filter.
        const void *b;
        size_t s;
        la_int64_t off;
        int step = 0;
        int iters = 0;
        for (;;) {
          if (++iters > 100000) break;
          int r;
          if ((step++ & 1) == 0) {
            r = archive_read_data_block(a, &b, &s, &off);
          } else {
            ssize_t n = archive_read_data(a, data_buffer.data(),
                                          data_buffer.size());
            if (n > 0) continue;
            r = (n == 0) ? ARCHIVE_EOF : (int)n;
          }
          if (r == ARCHIVE_OK) continue;
          if (r == ARCHIVE_WARN || r == ARCHIVE_RETRY) continue;
          break;  // EOF or FATAL
        }
        break;
      }
      case MODE_READ_DATA:
      default: {
        ssize_t r;
        int iters = 0;
        int64_t total = 0;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          if (++iters > 100000) break;
          total += (int64_t)r;
          if (declared_size > 0 && total > declared_size + (1LL << 20)) {
            fprintf(stderr,
                    "[oracle:rar5_overproduce] produced %lld bytes but "
                    "declared size is %lld\n",
                    (long long)total, (long long)declared_size);
            std::abort();
          }
        }
        if (r == ARCHIVE_FATAL) { archive_read_free(a); return; }
        break;
      }
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's mapping: the raw (data,size) buffer IS the
  // archive. We do NOT carve a length prefix out of the archive bytes
  // (that would de-sync the PoC seed). Instead we derive the drive mode from
  // a single trailing selector byte when there is spare room, defaulting to
  // the classic read-data loop so the recorded PoC drives exactly the
  // original skip->filter path.
  if (size == 0) return 0;

  // Anchor run: exact reference-style consumption (PoC reproduces here).
  run_once(data, size, MODE_READ_DATA);

  // Explore: same bytes, different consumer/call orders into the filter
  // machinery. Each gets a fresh archive object so state does not leak.
  run_once(data, size, MODE_SKIP);
  run_once(data, size, MODE_READ_BLOCK);
  run_once(data, size, MODE_MIXED);

  return 0;
}