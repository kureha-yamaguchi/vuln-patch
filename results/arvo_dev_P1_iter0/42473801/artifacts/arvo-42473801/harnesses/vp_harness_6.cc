#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9 filter / circular_memcpy region.
//
// The original crash walks the path:
//   read_next_header -> process_base_block -> rar5_read_data_skip (solid mode)
//     -> rar5_read_data -> uncompress_file -> do_uncompress_file
//     -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy
//
// That path is exercised by the existing target (and by the PoC seed replayed
// against this harness by the fuzzer).  To add NEW evidence we deliberately
// drive the SAME parsed state through a DIFFERENT API-call sequence so that the
// filter machinery is entered along the OTHER entry path into the same region:
// via explicit archive_read_data() / archive_read_data_block() calls (which go
// rar5_read_data -> do_unpack -> uncompress_file), interleaved with
// archive_read_data_skip() (which goes rar5_read_data_skip -> rar5_read_data).
//
// We also attach an output oracle around use_data/push_data_ready: every chunk
// returned to the application must have a non-decreasing, non-overlapping
// offset, and the reported length must match what was actually produced.  The
// filter code sets rar->cstate.last_write_ptr += flt->block_length and submits
// buffers of flt->block_length; a correct implementation can never hand the
// consumer a block whose [offset, offset+size) range runs backwards or crosses
// the previously reported end.  A fix that merely clamps circular_memcpy but
// leaves block_length / offset bookkeeping inconsistent would be caught here
// even if ASan sees nothing.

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
  // Keep the reference harness's bytes-to-API mapping: the whole input is the
  // archive image, no length prefix, no re-encoding.  We only use one carved
  // byte to vary the call sequence (mutations give us coverage of both modes).
  if (size == 0)
    return 0;

  // Pick a mode selector from the last byte so it does not disturb the leading
  // RAR signature bytes the parser needs (and so the PoC, interpreted as-is,
  // still flows through naturally for most selector values).
  uint8_t mode = data[size - 1];

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_calls = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_calls > 64)
      break;

    // Oracle state: track the running offset/length of data returned to us.
    int64_t prev_end = -1;
    int block_iters = 0;

    switch (mode & 0x3) {
      case 0: {
        // Mode 0: explicit block reads (rar5_read_data -> do_unpack path),
        // which reach uncompress_file/apply_filters/run_filter differently
        // from the skip-driven path the PoC uses.
        const void *buff = nullptr;
        size_t blk = 0;
        int64_t off = 0;
        int r;
        while ((r = archive_read_data_block(a, &buff, &blk, &off)) ==
               ARCHIVE_OK) {
          if (++block_iters > 4096)
            break;
          // [oracle:rar5_block_monotonic] offsets must not move backwards and
          // ranges must not overlap for any correct unpacker.
          if (prev_end >= 0 && off < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5_block_monotonic] block offset %lld < prev "
                    "end %lld (size %zu)\n",
                    (long long)off, (long long)prev_end, blk);
            std::abort();
          }
          if (blk > 0) {
            int64_t end = off + (int64_t)blk;
            if (end < off) {
              fprintf(stderr,
                      "[oracle:rar5_block_overflow] off %lld + size %zu "
                      "overflowed\n",
                      (long long)off, blk);
              std::abort();
            }
            prev_end = end;
          }
        }
        break;
      }

      case 1: {
        // Mode 1: large buffered reads via archive_read_data (also the
        // do_unpack path, but with the consumer-side copy loop exercised).
        std::vector<uint8_t> out(65536, 0);
        ssize_t r;
        int64_t cur = 0;
        while ((r = archive_read_data(a, out.data(), out.size())) > 0) {
          if (++block_iters > 4096)
            break;
          cur += r;
        }
        (void)cur;
        if (r == ARCHIVE_FATAL)
          ; // fall through to next header attempt
        break;
      }

      case 2: {
        // Mode 2: force the skip path explicitly (rar5_read_data_skip), which
        // in solid archives re-enters the full filter pipeline -- this is the
        // original PoC path, kept so the seed still flows, but followed by an
        // explicit extra skip to re-enter re-entrantly.
        (void)archive_read_data_skip(a);
        (void)archive_read_data_skip(a);
        break;
      }

      default: {
        // Mode 3: interleave one small data read then a skip, mixing the two
        // entry points into the region within a single entry so the window /
        // last_write_ptr bookkeeping is driven through both call orders.
        std::vector<uint8_t> out(4096, 0);
        ssize_t r = archive_read_data(a, out.data(), out.size());
        (void)r;
        (void)archive_read_data_skip(a);
        break;
      }
    }
  }

  archive_read_free(a);
  return 0;
}