#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the project's reference harness byte-to-API mapping:
// hand the whole (data,size) buffer to the archive reader in one shot.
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

// This harness opens a DIFFERENT public route into the rar5 decompression
// region than the reference target.  Instead of the generic
// archive_read_data(buff,size) loop, it drives the same parsed state through:
//
//   * archive_read_format_name()   (public API not used by accepted harnesses)
//   * archive_read_header_position()
//   * archive_read_data_block()    (the sparse/block entry point into
//                                   rar5_read_data -> do_unpack -> uncompress_file
//                                   -> process_block -> do_uncompress_block ->
//                                   decode_number -> read_bits_16)
//
// archive_read_data_block() reaches rar5_read_data along a path that does NOT
// go through archive_read_data()'s zero-padding / memcpy machinery, exercising
// use_data()/do_unpack() directly and letting read_ahead/merge_block feed the
// block buffer that read_bits_16 indexes past.
//
// It also interleaves archive_read_data_skip() (rar5_read_data_skip -> the skip
// path of rar5_read_data) between blocks, which drives the parser into
// different internal state (skip_mode, bytes_remaining bookkeeping) before the
// decode loop runs again.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // First carved byte selects the interleaving strategy so the fuzzer can
  // explore the block / skip / header ordering without re-encoding the payload.
  const uint8_t mode = data[0];

  // The remainder (including the RAR signature region) is the archive payload.
  // We do NOT strip or re-encode it: the reader sees the raw bytes, preserving
  // the PoC's validity as a seed.
  Buffer buffer = {data, size};

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Restrict to rar5 specifically rather than "format_all": a narrower,
  // distinct option set that funnels the input straight into the rar5 reader.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    ++header_count;

    // Touch public metadata accessors (new entry points for this set) --
    // harmless on correct inputs, keeps the entry state live.
    const char *fmt = archive_format_name(a);
    (void)fmt;
    int64_t hpos = archive_read_header_position(a);
    (void)hpos;

    // Decide, from carved bits + header index, how to drain this entry's
    // data.  Each branch reaches rar5_read_data but through a distinct public
    // API path and state.
    const uint8_t branch = (uint8_t)(mode ^ (uint8_t)header_count);

    if ((branch & 0x3) == 0) {
      // Route A: block interface -> rar5_read_data via archive_read_data_block.
      const void *blk = NULL;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int bret;
      int guard = 0;
      while ((bret = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        if (++guard > 4096)
          break;
      }
      if (bret == ARCHIVE_FATAL)
        break;
    } else if ((branch & 0x3) == 1) {
      // Route B: skip first, then try to read a block.  rar5_read_data_skip
      // sets up skip_mode state, then the block read re-enters the decode loop
      // with that state -- a different sequence into process_block.
      archive_read_data_skip(a);
      const void *blk = NULL;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int bret;
      int guard = 0;
      while ((bret = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        if (++guard > 4096)
          break;
      }
      if (bret == ARCHIVE_FATAL)
        break;
    } else if ((branch & 0x3) == 2) {
      // Route C: interleave a single block read with a skip, exercising the
      // bytes_remaining / write_ptr bookkeeping across a partial drain.
      const void *blk = NULL;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int bret = archive_read_data_block(a, &blk, &blk_sz, &blk_off);
      (void)bret;
      archive_read_data_skip(a);
    } else {
      // Route D: pure skip of this entry (rar5_read_data_skip path only).
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }

    // Metamorphic / consistency oracle: header position must never move
    // backwards as we advance through the archive.  Any correct reader keeps
    // read_header_position monotonic non-decreasing.
    static thread_local int64_t s_last_pos = -1;
    int64_t pos_now = archive_read_header_position(a);
    if (pos_now < s_last_pos) {
      fprintf(stderr,
              "[oracle:hpos-monotonic] header_position went backwards: "
              "%lld < %lld\n",
              (long long)pos_now, (long long)s_last_pos);
      std::abort();
    }
    s_last_pos = pos_now;

    if (header_count > 4096)
      break;
  }

  archive_read_free(a);
  return 0;
}