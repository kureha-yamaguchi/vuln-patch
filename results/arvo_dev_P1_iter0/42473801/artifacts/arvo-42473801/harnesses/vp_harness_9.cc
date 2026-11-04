#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 filter/circular_memcpy overflow.
//
// The reference harness drives the data via archive_read_data() after
// archive_read_next_header(), which walks straight into the recorded crash.
//
// This harness takes a DIFFERENT route into the same under-fuzzed region:
//   - It exercises the rar5 skip path (archive_read_next_header advancing
//     from one header to the next triggers rar5_read_data_skip on the
//     previously-opened entry, i.e. process_base_block -> rar5_read_data_skip
//     -> rar5_read_data -> ... -> apply_filters -> run_filter). This reaches
//     the filter machinery via the SKIP entry path rather than the explicit
//     read-data path, so the stack to the fault differs.
//   - It also adds a metamorphic / invariant oracle that no sanitizer
//     performs: for a correct implementation, the number of bytes handed to
//     the application via successive archive_read_data() calls for a single
//     entry must never exceed the declared entry size. A filter that writes
//     a block whose length exceeds what was actually unpacked (the same root
//     cause that lets circular_memcpy read past the window buffer) will
//     surface here as "produced more than declared" even in a build that
//     merely silenced the ASan symptom.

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
  if (size == 0)
    return 0;

  // ----- Pass 1: SKIP-driven route into the filter region. -----
  // We deliberately do NOT call archive_read_data() for each entry here.
  // Instead we keep requesting the next header; for solid rar5 archives the
  // library must internally extract-and-dispose the previous entry's data to
  // set up the window buffer, driving rar5_read_data_skip -> rar5_read_data
  // -> do_unpack -> uncompress_file -> apply_filters -> run_filter. This is a
  // distinct entry path into circular_memcpy from the read-data path.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_guard = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          // Intentionally skip data (do not read it) so the next
          // next_header() call forces the internal skip/extract path.
          if (++hdr_guard > 4096)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ----- Pass 2: read-data route WITH an output-size invariant oracle. -----
  {
    struct archive *a = archive_read_new();
    if (!a)
      return 0;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
        ARCHIVE_OK) {
      archive_read_free(a);
      return 0;
    }

    std::vector<uint8_t> data_buffer(65536, 0);
    struct archive_entry *entry;
    int hdr_guard = 0;

    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      if (++hdr_guard > 4096)
        break;

      // Declared size for this entry, if the format reported one.
      int have_size = archive_entry_size_is_set(entry);
      la_int64_t declared = have_size ? archive_entry_size(entry) : -1;

      // Accumulate bytes actually produced to the application.
      unsigned long long produced = 0;
      la_int64_t last_offset = -1;
      ssize_t r;
      int chunk_guard = 0;

      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        produced += (unsigned long long)r;

        // Invariant: a single read must not exceed the supplied buffer.
        if ((size_t)r > data_buffer.size()) {
          fprintf(stderr,
                  "[oracle:read_exceeds_buffer] archive_read_data returned "
                  "%zd for a %zu-byte buffer\n",
                  r, data_buffer.size());
          std::abort();
        }

        // Invariant: for a known-size entry, the running total of decoded
        // bytes must never exceed the declared uncompressed size. The filter
        // overflow root cause is precisely a block_length that outruns what
        // was really unpacked; if a fix merely masks the ASan read but still
        // lets the filter emit an over-long block, this fires.
        if (have_size && declared >= 0 &&
            produced > (unsigned long long)declared) {
          fprintf(stderr,
                  "[oracle:overproduce] entry declared %lld bytes but decoder "
                  "produced at least %llu bytes\n",
                  (long long)declared, produced);
          std::abort();
        }

        last_offset = (la_int64_t)produced; // monotonic proxy
        (void)last_offset;

        if (++chunk_guard > 100000)
          break;
      }

      if (r == ARCHIVE_FATAL)
        break;
    }

    archive_read_free(a);
  }

  return 0;
}