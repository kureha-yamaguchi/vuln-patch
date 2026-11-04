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
////////////////////////////////////////////////////////////////////////////////
#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

// Reader callback: hand the whole input to the archive library in one block.
// Same bytes-to-API mapping as the reference harness, so the recorded PoC stays
// a valid seed.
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

// Build a fresh archive_read object configured for RAR5 (plus everything, so
// that filter autodetection and format autodetection behave exactly as in the
// production reader that found the bug).
struct archive *open_reader(Buffer *buffer) {
  struct archive *a = archive_read_new();
  if (!a)
    return nullptr;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  // Explicit rar5 enable in case support_format_all ordering matters.
  archive_read_support_format_rar5(a);
  if (archive_read_open(a, buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return nullptr;
  }
  return a;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a tiny control byte off the FRONT without disturbing the bytes that
  // reach the parser: we reconstruct the payload as a copy so the recorded PoC
  // (passed whole, when size matches) still flows to the RAR5 reader. We select
  // a "mode" from a hash of the input rather than a length prefix, so mutation
  // explores sibling call orders while the seed itself stays intact.
  //
  // IMPORTANT: the main payload passed to the library is ALWAYS the full
  // (data, size). That preserves the PoC's bytes-to-API mapping exactly.
  unsigned mode = 0;
  for (size_t i = 0; i < size; ++i)
    mode = mode * 131u + data[i];
  mode %= 4u;

  // ---------------------------------------------------------------------------
  // EXPLORE BEFORE ANCHOR.
  //
  // Phase A: drive sibling entry paths / query functions on a FIRST reader
  // object. This touches process_head_file / process_head_service / entry
  // accessors / archive_read_data_block / archive_read_data_skip BEFORE we take
  // the crashing path, so on the fixed build we get coverage of those routes.
  //
  // The crash path is apply_filters -> run_filter -> run_e8e9_filter ->
  // circular_memcpy, reached through rar5_read_data_skip during the NEXT header
  // read of a solid archive. The sibling route process_head_service ->
  // rar5_read_data_skip is an *alternative* way into the same uncompress_file /
  // apply_filters / circular_memcpy region; by exercising header iteration with
  // entry queries we steer mutation toward both.
  // ---------------------------------------------------------------------------
  {
    Buffer buffer = {data, size};
    struct archive *a = open_reader(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int hdr_count = 0;
      while (hdr_count < 64 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        ++hdr_count;

        // Touch a range of entry accessors (depth-2 uncovered funcs).
        if (entry) {
          (void)archive_entry_pathname(entry);
          (void)archive_entry_pathname_utf8(entry);
          (void)archive_entry_size(entry);
          (void)archive_entry_mode(entry);
          (void)archive_entry_mtime(entry);
          (void)archive_entry_filetype(entry);
          (void)archive_entry_is_encrypted(entry);
        }

        // Exercise block-wise data reads: archive_read_data_block ->
        // rar5_read_data -> do_unpack -> uncompress_file -> ... this is a
        // DIFFERENT drain path than archive_read_data() used by the reference
        // harness, so it opens the second route into the filter region.
        if ((mode & 1u) == 0) {
          const void *blk = nullptr;
          size_t blk_sz = 0;
          int64_t blk_off = 0;
          int bret;
          int guard = 0;
          while (guard++ < 4096 &&
                 (bret = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
                     ARCHIVE_OK) {
            // consume nothing; just force unpacking
          }
          if (bret == ARCHIVE_FATAL)
            break;
        } else {
          // Alternative drain: byte-buffer reads (matches reference harness),
          // which also progresses the unpacker and eventually triggers the
          // skip-of-pending-file path on the next header.
          std::vector<uint8_t> dbuf(getpagesize(), 0);
          ssize_t r;
          int guard = 0;
          while (guard++ < 4096 &&
                 (r = archive_read_data(a, dbuf.data(), dbuf.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // Phase B (the ANCHOR): a fresh reader where we deliberately do NOT drain the
  // data between headers. _archive_read_next_header2 then invokes
  // archive_read_data_skip -> rar5_read_data_skip for the previous solid file,
  // which (in solid archives) extracts-and-discards, running the e8e9 filter
  // and hitting circular_memcpy. This is the recorded PoC's crash path.
  //
  // We also add a METAMORPHIC / consistency oracle below that no sanitizer
  // performs: for the same input, draining via archive_read_data_block and via
  // archive_read_data must report the same number of successfully-parsed
  // headers. A divergence that is not caused by a library-reported error
  // indicates state corruption in the shared uncompress/filter machinery.
  // ---------------------------------------------------------------------------
  int headers_skip_path = 0;
  {
    Buffer buffer = {data, size};
    struct archive *a = open_reader(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int guard = 0;
      // Never read the data; let the header loop do the skip that reaches
      // rar5_read_data_skip -> uncompress_file -> apply_filters.
      while (guard++ < 64 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        ++headers_skip_path;
        // Occasionally insert an explicit skip to exercise
        // archive_read_data_skip directly as well.
        if (entry && (archive_entry_size(entry) & 1))
          (void)archive_read_data_skip(a);
      }
      archive_read_free(a);
    }
  }

  // ---------------------------------------------------------------------------
  // Phase C: independent oracle run. Count headers reachable when we fully
  // drain with archive_read_data (reference-harness style). Any correct reader
  // must be monotone: reading-and-discarding data cannot expose FEWER valid
  // headers than skipping, up to a library-signalled fatal error. We only
  // compare when neither run hit a fatal termination mid-stream, to avoid false
  // positives from inputs the library legitimately rejects at different points.
  // ---------------------------------------------------------------------------
  if (mode == 2u) {
    Buffer buffer = {data, size};
    struct archive *a = open_reader(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int headers_drain_path = 0;
      bool fatal = false;
      int guard = 0;
      while (guard++ < 64 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        ++headers_drain_path;
        std::vector<uint8_t> dbuf(getpagesize(), 0);
        ssize_t r;
        int dg = 0;
        while (dg++ < 4096 &&
               (r = archive_read_data(a, dbuf.data(), dbuf.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL) {
          fatal = true;
          break;
        }
      }
      archive_read_free(a);

      // Oracle: if both runs completed without a fatal, the number of headers
      // surfaced by skipping must not EXCEED the number surfaced by draining by
      // more than one (the trailing in-progress entry). A large discrepancy
      // means the skip path and the drain path disagree about stream structure,
      // which for a deterministic parser over identical bytes is a bug in the
      // shared unpack/filter state machine (the region this harness probes).
      if (!fatal && headers_skip_path > headers_drain_path + 1) {
        fprintf(stderr,
                "[oracle:rar5-skip-drain-divergence] skip_headers=%d "
                "drain_headers=%d\n",
                headers_skip_path, headers_drain_path);
        std::abort();
      }
    }
  }

  return 0;
}