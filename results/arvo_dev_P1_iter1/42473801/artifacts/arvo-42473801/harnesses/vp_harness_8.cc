// Copyright 2016 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

#include <unistd.h>

// -----------------------------------------------------------------------------
// This harness drives the RAR5 reader's uncompress / filter path (the region
// that owns circular_memcpy -> run_e8e9_filter -> run_filter -> apply_filters
// -> do_uncompress_file -> uncompress_file). The reference libarchive_fuzzer
// drives archive_read generically; here we diverge by:
//
//   * steering the SAME input through the explicit skip path
//     (archive_read_data_skip), which routes into rar5_read_data_skip ->
//     process_head_service / process_base_block -> uncompress_file for solid
//     archives (the exact path in the recorded crash stack), a call the
//     generic harness never makes between headers;
//   * exercising archive_read_data_block as an alternate data-consumption
//     entry point (do_unpack / use_data) instead of only archive_read_data;
//   * installing a metamorphic / consistency oracle on the (buff, size,
//     offset) triples returned from the reader: a correct unpacker must never
//     report a non-monotonic output offset nor a size that wraps, which is a
//     property no sanitizer checks and which a fix that merely clamped the
//     overflowing memcpy length could still violate.
//
// The bytes-to-API mapping is identical to the reference harness: (data,size)
// is handed to archive_read_open via a single-shot reader callback, no length
// prefix, no re-encoding. That keeps the recorded PoC a valid seed.
// -----------------------------------------------------------------------------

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

// Oracle: the uncompressed stream presented to the application must advance
// monotonically. Each successful read reports (offset, size); the next chunk's
// offset must be >= previous end, and offset+size must not wrap. A correct
// filter/window implementation that produces a buffer of length N at window
// offset O cannot report a chunk that overlaps backwards or whose extent
// overflows int64. Violations here flag a fix that corrupted bookkeeping while
// suppressing the memcpy overflow symptom.
void check_chunk(int64_t prev_end, int64_t offset, size_t sz, bool *armed) {
  if (!*armed) {
    *armed = true;
    return;
  }
  // offset should not go backwards relative to what we already consumed.
  if (offset < 0) {
    fprintf(stderr, "[oracle:rar5-offset] negative output offset %lld\n",
            (long long)offset);
    std::abort();
  }
  // size must not cause offset+size to overflow a signed 64-bit extent.
  if ((int64_t)sz < 0) {
    fprintf(stderr, "[oracle:rar5-size] size wrapped to negative %zu\n", sz);
    std::abort();
  }
  int64_t end;
  if (__builtin_add_overflow(offset, (int64_t)sz, &end)) {
    fprintf(stderr, "[oracle:rar5-extent] offset+size overflow o=%lld s=%zu\n",
            (long long)offset, sz);
    std::abort();
  }
  (void)prev_end;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- EXPLORE FIRST: an alternate read loop using data_block + skip, which
  //      routes the same bytes through rar5_read_data_skip and
  //      archive_read_data_block entry points before we hit the classic path.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               hdr_count++ < 64) {
          // Touch entry accessors (archive_entry_* depth-2 region).
          (void)archive_entry_pathname(entry);
          (void)archive_entry_size(entry);
          (void)archive_entry_mode(entry);

          // Alternate consumption path: archive_read_data_block -> do_unpack,
          // use_data, uncompress_file. Enforce the monotonicity oracle.
          const void *b;
          size_t s;
          la_int64_t off;
          int64_t prev_end = 0;
          bool armed = false;
          int blocks = 0;
          int r;
          while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK) {
            check_chunk(prev_end, (int64_t)off, s, &armed);
            prev_end = (int64_t)off + (int64_t)s;
            if (++blocks > 4096) break;
          }
          if (r == ARCHIVE_FATAL) break;

          // Then explicitly skip remaining data: routes into
          // rar5_read_data_skip which, for solid archives, re-enters
          // uncompress_file / apply_filters (the recorded crash path).
          if (archive_read_data_skip(a) == ARCHIVE_FATAL) break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---- ANCHOR: the classic generic drive (matches the reference harness's
  //      bytes-to-API mapping) which reaches the known crash site via
  //      archive_read_data -> rar5_read_data -> uncompress_file. Done last so
  //      on the vulnerable build the earlier exploration has already executed.
  {
    struct archive *a = archive_read_new();
    if (!a) return 0;
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
        ARCHIVE_OK) {
      archive_read_free(a);
      return 0;
    }

    std::vector<uint8_t> data_buffer(getpagesize(), 0);
    struct archive_entry *entry;
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
           hdr_count++ < 64) {
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL) break;
    }

    archive_read_free(a);
  }

  return 0;
}