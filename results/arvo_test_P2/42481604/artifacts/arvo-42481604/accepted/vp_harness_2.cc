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

// New route into the rar5 decompression region (process_base_block ->
// uncompress_file -> process_block -> do_uncompress_block -> decode_number ->
// read_bits_16). Unlike the reference harness, this one:
//   * restricts format support to rar5 only (a distinct public option path),
//   * drives the data through archive_read_data_block() instead of
//     archive_read_data(), which feeds the same parsed state into the
//     decompression path via a different public entry point, and
//   * uses archive_read_data_skip() between reads to exercise the
//     skip_unprocessed_bytes() route that the fix actually touched.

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
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Distinct public option path: only register the rar5 reader. This steers
  // the input straight at the touched format code rather than through the
  // generic format autodetection used by the reference harness.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  for (int header_count = 0; header_count < 64; ++header_count) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the decompression region through archive_read_data_block(), a
    // different public entry point than the reference harness's
    // archive_read_data(). This reaches rar5_read_data() ->
    // do_uncompress_file() -> process_block() -> do_uncompress_block() ->
    // decode_number() -> read_bits_16() along an un-fuzzed call path.
    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;

    int data_ret;
    int guard = 0;
    while ((data_ret = archive_read_data_block(a, &block, &block_size,
                                               &offset)) == ARCHIVE_OK) {
      // Oracle: a successful data block must never report a negative size or
      // a negative offset. Any correct unpacker invariant; a corrupt block
      // that slips past the header sanity checks could violate it.
      if ((int64_t)block_size < 0) {
        fprintf(stderr,
                "[oracle:rar5-negative-blocksize] block_size wrapped\n");
        std::abort();
      }
      if (offset < 0) {
        fprintf(stderr, "[oracle:rar5-negative-offset] negative offset\n");
        std::abort();
      }
      if (++guard > 4096)
        break;
    }

    if (data_ret == ARCHIVE_FATAL)
      break;

    // Exercise the skip route that the fix lives next to
    // (skip_unprocessed_bytes / rar5_read_data_skip). This forces the
    // library to discard any remaining bytes of the current entry before
    // the next header is parsed.
    int skip_ret = archive_read_data_skip(a);
    if (skip_ret == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}