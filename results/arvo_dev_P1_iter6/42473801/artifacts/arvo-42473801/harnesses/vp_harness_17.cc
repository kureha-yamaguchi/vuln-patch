#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3: run_arm_filter — RAR5 solid archive, FILTER_ARM descriptor.
//
// We open a RAR5 archive via the public archive_read API using an in-memory
// reader. We build a container that starts from the recorded PoC's dialect
// (RAR5 magic + solid main header shape), but we splice fuzzer-controlled bytes
// into the filter-descriptor fields (block_start / block_length / filter type)
// so that the fuzzer can drive the FILTER_ARM dispatch in run_filter and reach
// the same unchecked circular_memcpy / window-indexing assumption via
// run_arm_filter rather than run_e8e9_filter.
//
// Route differences from the existing set:
//  - We also exercise archive_read_data_block (a public entry no accepted
//    rar5-route harness drives into this region) as the extraction path,
//    giving a second public route into do_unpack -> uncompress_file ->
//    apply_filters -> run_filter for a (possibly) non-skip extraction.
//  - We steer the filter type field toward FILTER_ARM (type encoding 3) so the
//    dispatch lands in run_arm_filter, a region function not yet exercised.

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

// The 8-byte RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                    0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  // Carve a few controlling bytes that the fuzzer can steer freely. These
  // influence (via splicing) the filter-descriptor-shaped region. We do NOT
  // clamp them to "safe" values — the whole point is to let block_start /
  // block_length / filter-type run wild.
  uint8_t type_sel = data[0];       // steer filter type toward ARM
  uint8_t bstart_lo = data[1];
  uint8_t blen_lo = data[2];
  uint8_t blen_hi = data[3];

  // Build a container: RAR5 signature followed by the fuzzed payload, with a
  // small spliced region near the front that resembles a filter descriptor.
  // The RAR5 parser will consume the real structure out of the bytes; we just
  // guarantee the dialect (correct magic) so the fuzzer starts inside RAR5
  // instead of having to rediscover it, and we nudge a few bytes so the
  // mutator more readily lands on a FILTER_ARM descriptor.
  std::vector<uint8_t> container;
  container.reserve(size + sizeof(kRar5Sig) + 8);
  container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

  // Append the rest of the fuzz data as the body (skip the carve bytes we used
  // as steering so the body still varies with mutation but isn't a pure copy).
  container.insert(container.end(), data + 4, data + size);

  // Splice the steering bytes into the body. These positions are heuristic;
  // the mutator will refine them. Guard against short bodies.
  if (container.size() > sizeof(kRar5Sig) + 6) {
    size_t off = sizeof(kRar5Sig);
    // Encourage the low filter-type nibble toward ARM (type value 3 in the
    // RAR5 filter type encoding). We bias but do not force, so the fuzzer can
    // reach DELTA/E8/E8E9 too.
    container[off + 0] ^= (uint8_t)(type_sel & 0x03);
    container[off + 2] ^= bstart_lo;
    container[off + 4] ^= blen_lo;
    container[off + 5] ^= blen_hi;
  }

  // --- Route A: skip/extract path (solid archive filter trigger) ---------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_ret;
        int guard = 0;
        while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          // Drive extraction via the block API (a distinct public route into
          // do_unpack -> uncompress_file -> apply_filters -> run_filter).
          const void *b;
          size_t s;
          la_int64_t o;
          int r;
          int inner = 0;
          while ((r = archive_read_data_block(a, &b, &s, &o)) == ARCHIVE_OK) {
            if (++inner > 4096)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
          if (++guard > 256)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // --- Route B: generic read_data path, separate archive instance --------
  // Re-parse the same container via archive_read_data so the solid-skip path
  // (rar5_read_data_skip -> rar5_read_data) is exercised during header reads.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> sink(65536, 0);
        struct archive_entry *entry;
        int hdr_ret;
        int guard = 0;
        while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          ssize_t r;
          int inner = 0;
          while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++inner > 4096)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
          if (++guard > 256)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}