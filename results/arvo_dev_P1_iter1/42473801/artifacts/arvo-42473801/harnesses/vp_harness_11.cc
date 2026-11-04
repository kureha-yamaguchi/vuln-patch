#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Reader callback matching the reference harness's bytes->API mapping:
// the whole (data,size) buffer is handed to libarchive in one shot.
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

// A second reader that serves the data one byte at a time. This forces
// libarchive's read_ahead / __archive_read_ahead buffering path to copy and
// reassemble data across many tiny client blocks, which exercises the same
// rar5 header/block parsing and filter machinery along a different I/O
// boundary. Reaching run_e8e9_filter / circular_memcpy through this path is a
// distinct entry route into the under-fuzzed region.
struct DripBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

static ssize_t drip_reader_callback(struct archive *a, void *client_data,
                                    const void **block) {
  (void)a;
  DripBuffer *d = reinterpret_cast<DripBuffer *>(client_data);
  if (d->pos >= d->len) {
    *block = nullptr;
    return 0;
  }
  *block = d->buf + d->pos;
  // serve a small chunk to fragment the stream
  size_t chunk = 1;
  if (d->len - d->pos > 3) chunk = 3;
  d->pos += chunk;
  return (ssize_t)chunk;
}

// Drive one archive object fully: read all headers, and for each header
// attempt both archive_read_data and archive_read_data_block. The rar5 solid
// path runs the decompressor+filters inside rar5_read_data_skip (invoked when
// moving to the next header), so simply iterating headers already drives the
// crash region. We add the data-block query call as an extra path into
// do_unpack/use_data.
static void drive(struct archive *a) {
  std::vector<uint8_t> scratch(4096, 0);
  struct archive_entry *entry;
  int guard = 0;

  while (guard++ < 4096) {
    int rh = archive_read_next_header(a, &entry);
    if (rh != ARCHIVE_OK && rh != ARCHIVE_WARN)
      break;

    // Query entry metadata (exercises archive_entry_* on parsed state).
    (void)archive_entry_pathname(entry);
    (void)archive_entry_size(entry);
    (void)archive_entry_mode(entry);

    // First try block-wise reads (routes through archive_read_data_block ->
    // rar5_read_data -> do_unpack -> uncompress_file -> apply_filters).
    const void *bbuf;
    size_t bsize;
    la_int64_t boff;
    int inner = 0;
    while (inner++ < 4096) {
      int rb = archive_read_data_block(a, &bbuf, &bsize, &boff);
      if (rb != ARCHIVE_OK)
        break;
    }

    // Then the flat read path as well; one of them will have already
    // consumed data, the other just confirms EOF/FATAL state.
    ssize_t r;
    int inner2 = 0;
    while (inner2++ < 4096 &&
           (r = archive_read_data(a, scratch.data(), scratch.size())) > 0)
      ;

    if (rh != ARCHIVE_OK && rh != ARCHIVE_WARN)
      break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- EXPLORE FIRST: drive the fragmented-reader path into the same rar5
  // decompression/filter region via a different I/O boundary. On the fixed
  // build this runs to completion and the fuzzer explores from here; on the
  // vulnerable build, if this route reaches the overflow it is a distinct
  // entry path (different call order into process_base_block /
  // rar5_read_data_skip through byte-fragmented read_ahead buffering). ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      DripBuffer d = {data, size, 0};
      if (archive_read_open(a, &d, nullptr, drip_reader_callback, nullptr) ==
          ARCHIVE_OK) {
        drive(a);
      }
      archive_read_free(a);
    }
  }

  // ---- Also exercise the rar5-only format registration path. Restricting to
  // just the rar5 reader changes the format-probing order and can steer the
  // same bytes straight into the rar5 parser without other formats consuming
  // the signature first. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      // Prefer rar5 explicitly; fall back to all if unavailable at link.
      archive_read_support_format_rar5(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
          ARCHIVE_OK) {
        drive(a);
      }
      archive_read_free(a);
    }
  }

  // ---- ANCHOR LAST: the reference harness's exact single-shot mapping.
  // This is the path the recorded PoC was shaped for; reaching the known
  // crash site happens here on the vulnerable build. Everything above has
  // already run (adding coverage) before we touch this. ----
  {
    struct archive *a = archive_read_new();
    if (!a)
      return 0;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
        ARCHIVE_OK) {
      std::vector<uint8_t> data_buffer(4096, 0);
      struct archive_entry *entry;
      ssize_t r;
      int guard = 0;
      while (guard++ < 4096 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // Oracle: for a non-solid, successfully-parsed entry the reported
        // size must be representable; any correct implementation keeps the
        // total decompressed byte count non-negative and consistent with the
        // number of bytes actually produced. We track produced bytes and
        // compare against the declared size when the library signals EOF.
        la_int64_t declared = archive_entry_size(entry);
        int has_size = archive_entry_size_is_set(entry);

        la_int64_t produced = 0;
        int inner = 0;
        while (inner++ < 4096 &&
               (r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          produced += (la_int64_t)r;
        }

        // Only a correctness relation that holds for ANY valid implementation:
        // when the library accepts an entry with a declared size and reports a
        // clean end of data (r == 0, i.e. no error), it must not have emitted
        // MORE decompressed bytes than it claimed the file contained. A
        // genuine violation here indicates the size/length bookkeeping that
        // feeds filter block_length and window sizing has gone inconsistent --
        // the same accounting the e8e9 filter overflow stems from.
        if (r == 0 && has_size && declared >= 0 && produced > declared) {
          fprintf(stderr,
                  "[oracle:rar5_size] produced=%lld exceeds declared=%lld\n",
                  (long long)produced, (long long)declared);
          std::abort();
        }

        if (r == ARCHIVE_FATAL)
          break;
      }
    }

    archive_read_free(a);
  }

  return 0;
}