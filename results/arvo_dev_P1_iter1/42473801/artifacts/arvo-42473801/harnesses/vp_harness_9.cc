#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback mirroring the reference harness's bytes-to-API mapping:
// the whole (data, size) buffer is handed to libarchive as a single block.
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

// This harness probes the SAME root cause (rar5 filter / circular_memcpy
// window read-out-of-bounds driven by filter block_start/block_length vs the
// allocated window) but through a DIFFERENT API call sequence and with an
// added metamorphic oracle.
//
// Difference from the already-covered harness:
//   * We reach the touched region primarily through the header-walk path
//     (archive_read_next_header -> rar5_read_data_skip -> uncompress_file),
//     which is the path named in the crash stack, but we interleave it with
//     the archive_read_data_block() sibling data entry point and with a second
//     independent decode of the SAME bytes. This exercises do_unpack /
//     use_data / process_block / rar5_read_data along an order the generic
//     harness does not use (header-skip-driven solid extraction mixed with
//     explicit block reads).
//   * Metamorphic oracle [oracle:rar5-skip-determinism]: decoding the same
//     input twice through two independent archive handles must agree on the
//     header-walk outcome (same number of successfully-read headers, same
//     terminal return class). A correct, deterministic parser has no reason to
//     disagree; a divergence indicates state that leaked across the allocation
//     boundary the crash is about (window_buf / filtered_buf lifetime).

static int walk_archive(const uint8_t *data, size_t size,
                        long *headers_out) {
  struct archive *a = archive_read_new();
  if (!a) {
    *headers_out = -1;
    return ARCHIVE_FATAL;
  }

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    *headers_out = -2;
    return ARCHIVE_FATAL;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = NULL;
  long headers = 0;
  int last = ARCHIVE_OK;

  for (;;) {
    int hr = archive_read_next_header(a, &entry);
    if (hr != ARCHIVE_OK) {
      last = hr;
      break;
    }
    headers++;

    // Explore the sibling data-entry path: alternate between the buffered
    // read API and the zero-copy block API on the same entry. This drives
    // use_data / do_unpack / rar5_read_data through a different call order
    // than the pure "read everything with archive_read_data" generic harness,
    // and crucially exercises the solid-skip extraction when the next header
    // is requested while data remains unconsumed.
    ssize_t r;
    int toggle = (int)(headers & 1);
    if (toggle) {
      const void *blk;
      size_t blk_sz;
      int64_t off;
      while (archive_read_data_block(a, &blk, &blk_sz, &off) == ARCHIVE_OK) {
        if (blk_sz == 0)
          break;
      }
    } else {
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL) {
        last = ARCHIVE_FATAL;
        break;
      }
    }

    // Deliberately do NOT always drain the data, so that the next
    // archive_read_next_header() triggers the skip-driven solid extraction
    // path (rar5_read_data_skip) which is the frame directly above the
    // crashing filter code.

    if (headers > 4096)  // guard pathological loops
      break;
  }

  archive_read_free(a);
  *headers_out = headers;
  return last;
}

static int classify(int ret) {
  switch (ret) {
    case ARCHIVE_EOF:   return 0;
    case ARCHIVE_OK:    return 1;
    case ARCHIVE_WARN:  return 2;
    case ARCHIVE_RETRY: return 3;
    default:            return 4;  // FATAL / other
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // First decode: drive the touched region (the anchor). On the vulnerable
  // build the recorded PoC crashes here, inside circular_memcpy.
  long headers1 = 0;
  int ret1 = walk_archive(data, size, &headers1);

  // Second independent decode of the SAME bytes, fresh handle, fresh rar5
  // context (fresh init_unpack / window_buf allocation). If the first decode
  // did not crash, this must reproduce exactly the same header-walk result:
  // a deterministic parser cannot depend on anything but the input bytes.
  long headers2 = 0;
  int ret2 = walk_archive(data, size, &headers2);

  // Metamorphic oracle: equivalent inputs (byte-identical) must map to equal
  // results. A disagreement means parser state survived the per-archive
  // allocation boundary the crash report is about (window_buf/filtered_buf
  // lifetime vs filter block offsets) — a sibling defect no sanitizer flags.
  if (headers1 != headers2 || classify(ret1) != classify(ret2)) {
    fprintf(stderr,
            "[oracle:rar5-skip-determinism] identical input produced "
            "divergent decode: headers %ld vs %ld, ret-class %d vs %d\n",
            headers1, headers2, classify(ret1), classify(ret2));
    std::abort();
  }

  return 0;
}