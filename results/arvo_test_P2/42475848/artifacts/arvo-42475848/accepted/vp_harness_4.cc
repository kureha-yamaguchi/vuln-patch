// Copyright 2016 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
//
// Variant-analysis harness for the RAR5 window_mask/window_size fix.
// Route: drive the PoC through the RAR5 reader using the SEEK-aware data
// path and the explicit rar5 format registration (via the "by_code" and
// direct rar5 registration entry points, plus archive_read_data_block /
// archive_read_data_skip), so the touched uncompress/push_data region is
// reached along a different entry sequence than the reference harness.
////////////////////////////////////////////////////////////////////////////////
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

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
  if (a == NULL)
    return 0;

  // Enable filters so compressed/filtered RAR5 containers still decode.
  archive_read_support_filter_all(a);

  // Divergence #1: register the rar5 format directly AND via by_code,
  // rather than through archive_read_support_format_all / _rar5 only.
  archive_read_support_format_rar5(a);
  // by_code is a distinct public route into format registration; map
  // RAR_V5 using its public constant exposed through the archive API.
  archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR_V5);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;

  // Divergence #2: iterate headers, but for each header drive the data
  // through archive_read_data_block() (the sparse/block-level reader that
  // pumps do_unpack -> uncompress_file -> do_uncompress_file ->
  // push_window_data -> push_data -> push_data_ready -> update_crc),
  // interleaved with skips so that rar5_read_data_skip -> rar5_read_data
  // (the newly ARCHIVE_EOF-hardened path) is exercised between entries.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // Alternate: on even entries consume via block reader, on odd entries
    // issue a skip first so the solid-window building path is hit, then
    // consume. This builds different internal window_mask/window_size
    // states across entries sharing the same solid stream.
    if ((header_count & 1) == 0) {
      // Skip triggers rar5_read_data_skip, which internally may call
      // rar5_read_data (and thus the uncompress -> crc region) in solid
      // mode to advance the window buffer.
      // archive_read_data_skip is the public wrapper for that.
      archive_read_data_skip(a);
    }

    const void *block;
    size_t block_size;
    int64_t offset;
    int r;
    int guard = 0;
    while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      // Touch the returned data so the compiler cannot elide the read and
      // so ASAN validates the push_data_ready buffer bounds.
      if (block != NULL && block_size > 0) {
        volatile uint8_t sink = 0;
        sink ^= reinterpret_cast<const uint8_t *>(block)[0];
        sink ^= reinterpret_cast<const uint8_t *>(block)[block_size - 1];
        (void)sink;
      }
      if (++guard > 100000)
        break;
    }

    if (r == ARCHIVE_FATAL)
      break;

    if (header_count > 64)
      break;
  }

  archive_read_free(a);
  return 0;
}