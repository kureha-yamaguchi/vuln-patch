// Copyright 2016 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
////////////////////////////////////////////////////////////////////////////////
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness byte-to-API mapping:
// the whole (buf,len) is handed to the library in one block, no prefix,
// no re-encoding.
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
  // Keep the PoC byte mapping intact: feed (data,size) directly to the
  // library through the reader callback, exactly as the reference harness
  // does. The RAR5 magic / headers are inside the fuzz input itself (the
  // seed PoC starts with "Rar!..."), so no synthetic container is spliced
  // over the main input.

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Register format support generically. IMPORTANT: do NOT also call
  // archive_read_support_format_rar5() explicitly alongside
  // archive_read_support_format_all() -- doing both double-registers rar5
  // and crashes in cleanup (get_context NULL deref). Use only the generic
  // registrar here so rar5 is registered exactly once.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // NEW ROUTE: instead of draining each entry with archive_read_data()
  // (the already-covered path through process_base_block -> rar5_read_data),
  // we iterate headers and, for every entry, call archive_read_data_skip().
  //
  // In a *solid* RAR5 archive, rar5_read_data_skip() does NOT simply jump
  // over bytes -- it extracts and discards each block (skip_mode path),
  // driving do_uncompress_file -> apply_filters -> run_filter with
  // the file-controlled block_length. The skip path is also the route that
  // process_head_service() takes for HEAD_SERVICE (0x03) entries: a service
  // entry with remaining bytes in a solid archive funnels into the same
  // decompress-while-skipping machinery. Explicitly requesting a skip on
  // every header exercises that service/skip route directly, rather than
  // the archive_read_data() route the accepted set already walks.
  //
  // We use archive_read_next_header2() with a caller-owned entry so the
  // header path differs from the reference harness's next_header() loop.
  struct archive_entry *entry = archive_entry_new();
  if (entry == NULL) {
    archive_read_free(a);
    return 0;
  }

  int header_count = 0;
  while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
    // Query entry metadata (exercise accessors that help steer the
    // library into realized entry state before the skip).
    if (archive_entry_size_is_set(entry)) {
      (void)archive_entry_size(entry);
    }

    // Drive the skip path -- this is the divergent route: for solid RAR5
    // archives this forces full block extraction/filter application while
    // discarding output, reaching apply_filters -> run_filter ->
    // run_e8e9_filter / run_delta_filter / run_arm_filter with the
    // file-controlled block_length.
    int sret = archive_read_data_skip(a);
    if (sret == ARCHIVE_FATAL)
      break;

    // Bound the number of headers processed per input so each execution
    // stays fast and we don't loop forever on pathological archives.
    if (++header_count > 64)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}