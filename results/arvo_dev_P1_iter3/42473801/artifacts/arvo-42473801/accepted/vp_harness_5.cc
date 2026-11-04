#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Drive RAR5 decoding into the filter-application machinery
// (do_uncompress_file -> apply_filters -> run_filter -> run_delta_filter /
//  run_e8e9_filter / run_arm_filter -> circular_memcpy) along routes the
// generic reference harness does not take:
//   - force the rar5 reader explicitly (archive_read_support_format_rar5 only),
//   - drive data extraction through archive_read_data_block (the streaming
//     entry that calls rar5_read_data / do_unpack directly),
//   - re-parse via archive_read_data_skip to exercise the solid skip-extract
//     loop (rar5_read_data_skip) as a distinct driver ordering,
//   - metamorphic oracle: two independent parses of the identical bytes must
//     agree on the first entry's declared size.

static int64_t parse_first_entry_size(const uint8_t *data, size_t size,
                                      int *ok) {
  *ok = 0;
  int64_t result = -1;

  struct archive *a = archive_read_new();
  if (!a)
    return result;

  // Distinct route: register ONLY the rar5 format (not support_format_all)
  // plus all filters, so a raw .rar5 stream is driven straight into the
  // rar5 reader even when wrapped by a decompression filter.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  if (archive_read_open_memory(a, data, size) != ARCHIVE_OK) {
    archive_read_free(a);
    return result;
  }

  struct archive_entry *entry = NULL;
  if (archive_read_next_header(a, &entry) == ARCHIVE_OK && entry) {
    *ok = 1;
    result = archive_entry_size(entry);
  }

  archive_read_free(a);
  return result;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // -------------------------------------------------------------------------
  // Pass 1: full walk driven through archive_read_data_block (the streaming
  // extraction entry). This reaches rar5_read_data -> do_unpack ->
  // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter ->
  // run_delta_filter and the oversized block_length overflow in
  // circular_memcpy, via a different read-driver than archive_read_data.
  // Between entries we use archive_read_data_skip to exercise the solid
  // skip-extract path (rar5_read_data_skip) explicitly.
  // -------------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          if (++header_count > 4096)
            break;

          // Alternate between block-wise extraction and skip-extraction so
          // both the do_unpack path and the rar5_read_data_skip solid path
          // get driven over the same filter descriptors.
          if (header_count & 1) {
            const void *block = NULL;
            size_t blen = 0;
            la_int64_t boff = 0;
            int r;
            int iters = 0;
            while ((r = archive_read_data_block(a, &block, &blen, &boff)) ==
                   ARCHIVE_OK) {
              if (++iters > 100000)
                break;
            }
            if (r == ARCHIVE_FATAL)
              break;
          } else {
            int r = archive_read_data_skip(a);
            if (r == ARCHIVE_FATAL)
              break;
          }
        }
      }
      archive_read_free(a);
    }
  }

  // -------------------------------------------------------------------------
  // Metamorphic oracle: two independent, identical parses of the same bytes
  // must agree on whether a first header exists and on its declared size.
  // Any correct implementation is deterministic over a fixed input buffer;
  // a mismatch indicates state leakage / nondeterminism in the rar5 reader
  // (e.g. uninitialized window/filter state surviving across instances).
  // -------------------------------------------------------------------------
  {
    int ok1 = 0, ok2 = 0;
    int64_t s1 = parse_first_entry_size(data, size, &ok1);
    int64_t s2 = parse_first_entry_size(data, size, &ok2);

    if (ok1 != ok2) {
      fprintf(stderr,
              "[oracle:rar5-determinism] header presence disagreed "
              "across identical parses: %d vs %d\n",
              ok1, ok2);
      std::abort();
    }
    if (ok1 && ok2 && s1 != s2) {
      fprintf(stderr,
              "[oracle:rar5-determinism] first entry size disagreed "
              "across identical parses: %lld vs %lld\n",
              (long long)s1, (long long)s2);
      std::abort();
    }
  }

  return 0;
}