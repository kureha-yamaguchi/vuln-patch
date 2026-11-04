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
// This harness drives the rar5 reader (the circular_memcpy / run_e8e9_filter
// call graph) through the public libarchive API, exactly like the reference
// harness maps bytes to API, but it EXPLORES around the anchor:
//
//   * before replaying the read loop that triggers the known filter overflow,
//     it exercises sibling entry points and metadata-query functions
//     (archive_read_next_header + archive_entry_* accessors, data_block path)
//     that the generic reference harness does not fully exercise in isolation;
//
//   * it drives rar5_read_data_skip (the skip path that is the parent of the
//     crash frame) explicitly via archive_read_data_skip, a different entry
//     into process_base_block -> rar5_read_data_skip than the plain read loop;
//
//   * it adds a metamorphic / consistency oracle on the reported offsets and
//     sizes of extracted data blocks. circular_memcpy copies the window region
//     [solid_offset+block_start, solid_offset+block_start+block_length) into a
//     filtered_buf that was malloc'd to exactly block_length bytes. A correct
//     implementation must never report, through the public API, a data block
//     whose (offset, size) runs backwards or whose cumulative extracted size
//     exceeds the entry's declared unpacked size by an absurd margin. Those are
//     relations any correct unpacker upholds; a fix that merely re-sizes the
//     buffer without fixing the start/length relationship would still violate
//     them.
// -----------------------------------------------------------------------------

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

// Open a fresh archive object over the same (data,size) input. Keeping the
// bytes-to-API mapping identical to the reference harness is what makes the
// recorded PoC a valid seed.
static struct archive *open_input(const uint8_t *data, size_t size,
                                  Buffer *buffer) {
  struct archive *a = archive_read_new();
  if (!a)
    return nullptr;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  buffer->buf = data;
  buffer->len = size;
  archive_read_open(a, buffer, nullptr, reader_callback, nullptr);
  return a;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---------------------------------------------------------------------------
  // PASS 1 (EXPLORE BEFORE ANCHOR): walk headers and query entry metadata
  // through the public accessor API. This drives process_head_file /
  // process_head_service / archive_entry_* query functions and the skip path
  // (archive_read_data_skip -> rar5_read_data_skip -> process_base_block)
  // BEFORE we trip the known filter overflow in the read loop. On the fixed
  // build (where the overflow is gone) this whole pass contributes fresh
  // coverage; on the vulnerable build it may crash here along a different
  // entry order, which is itself a distinct finding.
  // ---------------------------------------------------------------------------
  {
    Buffer buffer{nullptr, 0};
    struct archive *a = open_input(data, size, &buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int header_count = 0;
      while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
             header_count < 4096) {
        ++header_count;

        // Query metadata accessors — reaches archive_entry_* query paths.
        (void)archive_entry_pathname(entry);
        (void)archive_entry_pathname_utf8(entry);
        la_int64_t declared_size = archive_entry_size(entry);
        (void)archive_entry_mode(entry);
        (void)archive_entry_mtime(entry);
        (void)archive_entry_filetype(entry);

        // Drive the skip entry path explicitly (parent of the crash frame):
        // rar5_read_data_skip is reached via archive_read_data_skip. This is a
        // DIFFERENT call order into process_base_block than the read loop.
        int sret = archive_read_data_skip(a);
        if (sret == ARCHIVE_FATAL)
          break;
        (void)declared_size;
      }
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // PASS 2 (ANCHOR + ORACLE): re-open the same bytes and drive the data-block
  // read path (archive_read_data_block -> use_data/do_unpack -> uncompress_file
  // -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy).
  // While consuming, verify relations that any correct unpacker upholds about
  // the (offset, size) it reports back to the caller.
  // ---------------------------------------------------------------------------
  {
    Buffer buffer{nullptr, 0};
    struct archive *a = open_input(data, size, &buffer);
    if (!a)
      return 0;

    struct archive_entry *entry = nullptr;
    int header_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
           header_count < 4096) {
      ++header_count;

      la_int64_t declared_size = archive_entry_size(entry);

      // Use the block-based read API so that the library tells us the exact
      // (offset, size) of each produced chunk — the quantities that
      // circular_memcpy / run_e8e9_filter govern.
      const void *block = nullptr;
      size_t block_size = 0;
      la_int64_t block_offset = 0;

      la_int64_t prev_end = -1;      // monotonic end-offset tracker
      uint64_t cumulative = 0;       // total bytes reported
      int blocks = 0;

      int r;
      while ((r = archive_read_data_block(a, &block, &block_size,
                                          &block_offset)) == ARCHIVE_OK) {
        ++blocks;

        // Oracle A: a produced block of non-zero size must carry a valid
        // pointer. circular_memcpy fills filtered_buf; push_data_ready then
        // surfaces it. A null pointer with a positive size means the reported
        // length and the reported buffer disagree.
        if (block_size > 0 && block == nullptr) {
          fprintf(stderr,
                  "[oracle:rar5_null_block] data_block reported size=%zu "
                  "with NULL buffer\n",
                  block_size);
          std::abort();
        }

        // Oracle B: offsets must not run backwards. run_e8e9_filter copies the
        // window region [block_start, block_start+block_length) and advances
        // last_write_ptr by block_length; a correct unpacker reports data in
        // non-decreasing offset order. A regression in the start/length
        // relationship (the same arithmetic that sizes the circular_memcpy)
        // would surface here as a backwards or overlapping offset.
        if (block_offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5_neg_offset] negative data_block offset %lld\n",
                  (long long)block_offset);
          std::abort();
        }
        if (prev_end >= 0 && block_offset < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5_backwards] data_block offset %lld < previous "
                  "end %lld\n",
                  (long long)block_offset, (long long)prev_end);
          std::abort();
        }

        // Guard against overflow in end computation before updating tracker.
        if (block_size > (uint64_t)INT64_MAX ||
            block_offset > INT64_MAX - (la_int64_t)block_size) {
          fprintf(stderr,
                  "[oracle:rar5_offset_overflow] offset=%lld size=%zu "
                  "overflow\n",
                  (long long)block_offset, block_size);
          std::abort();
        }
        prev_end = block_offset + (la_int64_t)block_size;

        cumulative += (uint64_t)block_size;

        // Oracle C: cumulative produced bytes must not wildly exceed the
        // entry's declared unpacked size. The rar5 reader itself enforces
        // "Unpacker has written too many bytes" against unpacked_size; if the
        // public API hands back far more than declared, the filtered_buf
        // sizing (block_length) and the real amount copied diverged — the same
        // divergence that over-reads the window in circular_memcpy.
        if (declared_size > 0 &&
            cumulative > (uint64_t)declared_size + (64u * 1024u * 1024u)) {
          fprintf(stderr,
                  "[oracle:rar5_oversize] produced %llu bytes, declared size "
                  "%lld\n",
                  (unsigned long long)cumulative, (long long)declared_size);
          std::abort();
        }

        if (blocks > 1 << 20)
          break;
      }

      if (r == ARCHIVE_FATAL)
        break;
    }

    archive_read_free(a);
  }

  return 0;
}