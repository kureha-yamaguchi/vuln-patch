#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the rar5 CRC/push_data region.
//
// Anchor: feed the PoC bytes to the libarchive read API exactly as the
// reference harness does (whole (data,size) as a single in-memory block,
// no prefix consumed, no re-encoding), so the recorded PoC still drives
// straight into do_uncompress_file -> push_data -> push_data_ready ->
// update_crc -> crc32.
//
// New route: instead of only using archive_read_data(), this harness
// consumes file data via archive_read_data_skip() first. In rar5 that
// path runs rar5_read_data_skip(), which for solid streams still performs
// full stream processing (do_unpack -> uncompress_file -> do_uncompress_file)
// to build the window buffer, reaching the same CRC/push region through a
// different public entry point and skip_mode state than the plain
// archive_read_data() route the accepted harnesses walk.

static int try_skip_route(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Explicitly enable only rar5 plus the generic filters: a format/option
  // selection no accepted harness uses, steering the PoC into the rar5
  // reader via a distinct configuration.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  if (archive_read_open_memory(a, const_cast<uint8_t *>(data), size) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int hdr;
  while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    // Primary consumption via the skip entry point: drives
    // rar5_read_data_skip() and, for solid streams, the full uncompress
    // pipeline that reaches push_data/update_crc.
    int r = archive_read_data_skip(a);
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}

static int try_read_route(const uint8_t *data, size_t size) {
  // Secondary pass over the SAME bytes through the generic read path, so
  // that on a fixed build (where the skip route no longer crashes) the
  // fuzzer can still exercise the ordinary rar5_read_data() path and let
  // its mutations explore from there. This keeps the reference harness's
  // byte-to-API mapping intact as the anchor.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  if (archive_read_open_memory(a, const_cast<uint8_t *>(data), size) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> buf(65536, 0);
  struct archive_entry *entry = nullptr;
  int hdr;
  while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    la_ssize_t r;
    while ((r = archive_read_data(a, buf.data(), buf.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // New route first: skip-based consumption through the rar5-only config,
  // reaching the CRC/push region via rar5_read_data_skip().
  try_skip_route(data, size);

  // Then the generic read route over the same bytes, keeping the anchor's
  // byte-to-API mapping available for mutation-driven exploration.
  try_read_route(data, size);

  return 0;
}