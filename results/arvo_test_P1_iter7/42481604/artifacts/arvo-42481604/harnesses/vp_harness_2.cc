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

// H3 harness: decode_code_length length-code decode path.
//
// Root cause: read_bits_16 reads p[in_addr..in_addr+2] off the compressed
// block buffer with no reserved +3 slack over cur_block_size.  do_uncompress_block
// only tests in_addr against cur_block_size-1.  decode_code_length (reached when
// a decoded literal num >= 262) drives the shared bit cursor through additional
// decode_number / read_bits calls, so a block that decodes to the num>=262 range
// can push in_addr to the buffer end and provoke the same over-read along a
// different decode path.
//
// Route differences vs. the accepted set:
//   * We build a RAR5 container skeleton in-harness (fixed magic + version
//     marker) and splice the fuzz bytes into the data region, so the fuzzer
//     starts already inside the rar5 dialect and the mutator can shape the
//     Huffman table + bit stream that steers decode_code_length.
//   * We additionally call archive_read_data_block (a public entry point not
//     used by any accepted harness) to drive the rar5_read_data / do_unpack
//     path, opening a sibling route into the same region.
//   * We carve an explicit "read chunk size" from the fuzz bytes and give the
//     full range to the fuzzer rather than clamping to the page size, so the
//     amount of data pulled per call (which influences how far the decoder
//     advances in_addr before a block ends) is fuzzer-controlled.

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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve control bytes from the front, then treat the remainder as payload
  // that gets spliced after the RAR5 magic.  Keep minimum small so the recorded
  // PoC (which already begins with the magic) remains a valid seed: when the
  // payload itself already starts with the magic, the downstream buffer begins
  // with the real container and parsing proceeds as in the original.
  if (size < 3)
    return 0;

  // Fuzzer-controlled read chunk size: give it the whole 16-bit range so the
  // per-call data request (which affects how far the decoder advances before a
  // block boundary, i.e. where in_addr lands relative to cur_block_size) is not
  // clamped to a "safe" value.
  uint32_t chunk = ((uint32_t)data[0] << 8) | (uint32_t)data[1];
  if (chunk == 0)
    chunk = 1;
  // Mode selector for the exploratory call path.
  uint8_t mode = data[2] & 0x03;

  const uint8_t *payload = data + 3;
  size_t payload_len = size - 3;

  // Build the container.  If the payload already begins with the RAR5 magic
  // (as the seed PoC does once control bytes are stripped), we do not prepend a
  // second magic; otherwise we prepend the fixed signature so the fuzzer starts
  // inside the rar5 format dialect.
  std::vector<uint8_t> container;
  bool has_magic = payload_len >= sizeof(kRar5Magic) &&
                   memcmp(payload, kRar5Magic, sizeof(kRar5Magic)) == 0;
  if (!has_magic) {
    container.reserve(sizeof(kRar5Magic) + payload_len);
    container.insert(container.end(), kRar5Magic,
                     kRar5Magic + sizeof(kRar5Magic));
  } else {
    container.reserve(payload_len);
  }
  container.insert(container.end(), payload, payload + payload_len);

  if (container.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int iterations = 0;
  while (iterations++ < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the entry's data through the touched region.  mode picks among
    // sibling public entry points so the fuzzer can explore distinct call
    // chains into rar5_read_data / do_uncompress_block / decode_code_length.
    if (mode == 0) {
      // Classic read loop, chunk size fuzzer-controlled.
      std::vector<uint8_t> out(chunk, 0);
      la_ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, out.data(), out.size())) > 0) {
        if (++guard > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else if (mode == 1) {
      // Block-oriented entry point (archive_read_data_block) -- a public API
      // not exercised by the accepted harnesses.  This drives use_data /
      // do_unpack -> uncompress_file -> ... -> decode_code_length directly.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int guard = 0;
      int r;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        if (++guard > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Mixed: a block read followed by buffered reads, exercising the
      // transition between the two consumption paths within the same entry.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int r = archive_read_data_block(a, &blk, &blk_sz, &off);
      if (r == ARCHIVE_FATAL)
        break;
      std::vector<uint8_t> out(chunk, 0);
      la_ssize_t rr;
      int guard = 0;
      while ((rr = archive_read_data(a, out.data(), out.size())) > 0) {
        if (++guard > 4096)
          break;
      }
      if (rr == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}