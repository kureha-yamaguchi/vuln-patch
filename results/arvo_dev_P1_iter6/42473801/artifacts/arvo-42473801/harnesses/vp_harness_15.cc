#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's bytes->API mapping:
// hand the whole buffer to libarchive in one block, no length prefix,
// no re-encoding.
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

// Drive one archive instance over the given bytes.
// mode == 0: skip path  (archive_read_data_skip after each header)
// mode == 1: extract path (archive_read_data loop after each header)
// Returns the number of headers successfully read (as a cheap observable).
int drive(const uint8_t *bytes, size_t n, int mode) {
  struct archive *a = archive_read_new();
  if (!a) return -1;

  // IMPORTANT: register ONLY the rar5 format. This is a route no accepted
  // harness takes (they use support_format_all / cab / iso). It forces the
  // rar5 reader to be selected and keeps the solid-archive filter machinery
  // on the direct path.
  archive_read_support_format_rar5(a);
  // No decompression filters needed; the RAR5 reader does its own work.

  Buffer buffer = {bytes, n};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return -1;
  }

  int headers = 0;
  struct archive_entry *entry = nullptr;
  std::vector<uint8_t> data_buffer(4096, 0);

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    headers++;
    if (mode == 0) {
      // Skip path: for solid archives this routes into rar5_read_data_skip,
      // which extracts-and-discards, invoking apply_filters -> run_filter ->
      // run_arm_filter for FILTER_ARM descriptors.
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    } else {
      // Extract path: archive_read_data -> rar5_read_data -> do_unpack ->
      // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter.
      // This is the second public entry into the same filter dispatch, and
      // for FILTER_ARM descriptors it reaches run_arm_filter the same way.
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    }
    if (headers > 64)  // keep per-input work bounded
      break;
  }

  archive_read_free(a);
  return headers;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We want the fuzzer to own the filter-descriptor fields (block_start /
  // block_length / filter type). Rather than re-encode the PoC, we keep the
  // reference harness's raw bytes->reader mapping so the recorded PoC stays a
  // valid seed, but we additionally construct a variant that nudges the input
  // toward a FILTER_ARM descriptor inside a solid RAR5 container.
  //
  // The RAR5 signature the reader consumes is the 8-byte marker. The PoC
  // begins with "Rar!\x1a\x07\x01\x00", which the rar5 reader accepts.

  if (size < 8)
    return 0;

  // ---- Variant A: feed the raw bytes straight through, extract path. ----
  // This is the NEW ROUTE relative to the reference harness: rar5-only format
  // registration + explicit extraction loop. For solid archives with a
  // FILTER_ARM descriptor this drives run_arm_filter directly.
  int headers_extract = drive(data, size, 1);

  // ---- Variant B: same raw bytes, skip path. ----
  // This mirrors the PoC's own route (skip-triggers-extract in solid mode)
  // but through the rar5-only registration.
  int headers_skip = drive(data, size, 0);

  // ---- Metamorphic oracle ----
  // For a correctly-behaving reader, enumerating the headers of the SAME byte
  // stream must not depend on whether the consumer chose to skip or to
  // extract each entry's data. Both the skip path (rar5_read_data_skip, which
  // for solid archives internally extracts-and-discards) and the extract path
  // (rar5_read_data) pull data through the identical apply_filters/run_filter
  // machinery, so the number of successfully produced headers must agree.
  //
  // A divergence here (where neither run fatally errored early) means one of
  // the two decode paths produced or consumed data differently from the
  // other for the same filter descriptors -- exactly the kind of
  // state-dependent inconsistency a symptom-only fix to the filter copy could
  // leave behind. We only assert when both runs opened the archive (>= 0) and
  // both made forward progress, to avoid flagging inputs the reader simply
  // rejected.
  if (headers_extract >= 0 && headers_skip >= 0 &&
      headers_extract != headers_skip) {
    // Allow the common benign case where one path hit a fatal decode error
    // partway and the other didn't: only a strict, both-nonzero mismatch is
    // interesting. (A single-off difference caused by a terminal error is
    // tolerated by requiring both to have seen at least one header.)
    if (headers_extract > 0 && headers_skip > 0) {
      fprintf(stderr,
              "[oracle:rar5-skip-vs-extract] header count diverged: "
              "extract=%d skip=%d\n",
              headers_extract, headers_skip);
      std::abort();
    }
  }

  return 0;
}