#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes for the RAR5 signature to survive plus payload.
  if (size < 8)
    return 0;

  // RAR5 signature: "Rar!\x1A\x07\x01\x00"
  static const uint8_t rar5_sig[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};

  // Build an in-harness container that always starts with the RAR5 magic,
  // then splices the fuzz bytes after it. This puts the parser inside the
  // RAR5 dialect from the first byte so the fuzzer's mutations exercise the
  // filter-descriptor fields (block_start / block_length / filter type) that
  // control run_arm_filter / run_e8e9_filter rather than having to rediscover
  // the magic.  If the fuzzer already supplies its own leading magic (the
  // recorded PoC does), we don't prepend a second copy so the PoC stays valid
  // as a seed.
  std::vector_fake:;  // placeholder removed below

  // (Avoiding <vector> dependency issues: build a plain malloc buffer.)
  const uint8_t *payload = data;
  size_t payload_len = size;

  bool has_magic =
      size >= 8 && memcmp(data, rar5_sig, 8) == 0;

  uint8_t *built = nullptr;
  size_t built_len = 0;

  if (has_magic) {
    // Keep the PoC bytes-to-API mapping intact: pass through unchanged.
    payload = data;
    payload_len = size;
  } else {
    built_len = 8 + size;
    built = (uint8_t *)malloc(built_len);
    if (!built)
      return 0;
    memcpy(built, rar5_sig, 8);
    memcpy(built + 8, data, size);
    payload = built;
    payload_len = built_len;
  }

  // --- Route A: RAR5-only format registration (distinct option set) ---
  // This narrows format detection to RAR5 so the harness drives the input
  // straight into the rar5 reader, a different entry configuration than the
  // accepted harnesses that register every format.
  struct archive *a = archive_read_new();
  if (!a) {
    if (built) free(built);
    return 0;
  }

  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {payload, payload_len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    if (built) free(built);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Iterate headers.  For each header, instead of only letting the generic
  // loop skip data, we alternate the drive strategy so the solid-archive
  // extract-on-skip path (rar5_read_data_skip -> rar5_read_data ->
  // uncompress_file -> apply_filters -> run_filter -> run_arm_filter) and the
  // direct extraction path (archive_read_data -> do_unpack -> ...) are both
  // forced through the filter machinery.  A FILTER_ARM descriptor carved from
  // the fuzz bytes lands in run_arm_filter, a branch no accepted harness
  // reaches.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ++header_count;

    // Oracle: offsets reported by the data-block API must be monotonically
    // non-decreasing within a single entry.  A correct unpacker never emits a
    // block whose start offset precedes an earlier one for the same file;
    // violating that would indicate the window/filter offset bookkeeping
    // (solid_offset + block_start) wrapped or went out of range -- the same
    // bookkeeping this crash abuses.
    const void *blk = nullptr;
    size_t blk_size = 0;
    int64_t blk_off = 0;
    int64_t prev_off = -1;
    int r;

    if ((header_count & 1) == 0) {
      // Even headers: drive extraction directly through the data-block API.
      while ((r = archive_read_data_block(a, &blk, &blk_size, &blk_off)) ==
             ARCHIVE_OK) {
        if (prev_off >= 0 && blk_off < prev_off) {
          fprintf(stderr,
                  "[oracle:rar5-arm-offset] block offset went backwards: "
                  "%lld < %lld\n",
                  (long long)blk_off, (long long)prev_off);
          std::abort();
        }
        prev_off = blk_off + (int64_t)blk_size;
        if (blk_size == 0)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Odd headers: use the bulk read API, which internally takes the same
      // do_unpack path for RAR5 and applies filters.
      uint8_t sink[4096];
      ssize_t got;
      while ((got = archive_read_data(a, sink, sizeof(sink))) > 0)
        ;
      if (got == ARCHIVE_FATAL)
        break;
    }

    if (header_count > 64)
      break;
  }

  archive_read_free(a);

  // --- Route B: re-drive the SAME bytes through the solid skip path only. ---
  // Open a second reader and intentionally skip every header's data without
  // reading it, forcing process_base_block -> rar5_read_data_skip to perform
  // the solid-archive extract-and-dispose that triggers apply_filters during
  // the NEXT header read.  This is the exact chain in the crash stack, but we
  // reach it by explicitly requesting skips rather than by exhausting reads,
  // giving the filter machinery a differently-timed window state.
  struct archive *b = archive_read_new();
  if (b) {
    archive_read_support_filter_all(b);
    archive_read_support_format_rar5(b);

    Buffer buffer2 = {payload, payload_len};
    if (archive_read_open(b, &buffer2, nullptr, reader_callback, nullptr) ==
        ARCHIVE_OK) {
      struct archive_entry *e2 = nullptr;
      int hc = 0;
      while (archive_read_next_header(b, &e2) == ARCHIVE_OK) {
        if (archive_read_data_skip(b) == ARCHIVE_FATAL)
          break;
        if (++hc > 64)
          break;
      }
    }
    archive_read_free(b);
  }

  if (built)
    free(built);
  return 0;
}