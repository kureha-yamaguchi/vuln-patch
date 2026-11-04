#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback that hands the whole buffer over in a single shot,
// then signals EOF. This matches the reference harness's bytes->API
// mapping so the recorded PoC remains a valid seed.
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

// A skip callback: when present, libarchive may route rar5_read_data_skip /
// skip_unprocessed_bytes through the seek/skip machinery differently than the
// plain read-only reader. Providing it opens a distinct route into the
// touched skip_unprocessed_bytes / block-advance code.
static int64_t skip_callback(struct archive *a, void *client_data,
                             int64_t request) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  if (request < 0)
    return 0;
  if ((size_t)request > buffer->len)
    request = (int64_t)buffer->len;
  buffer->buf += request;
  buffer->len -= (size_t)request;
  return request;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to rar5 so mutated PoCs stay in the target format region.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};

  // Diverge from the reference harness: register a skip callback so the
  // skip_unprocessed_bytes / rar5_read_data_skip path can be driven through
  // the skip machinery, a route the generic harness does not exercise.
  archive_read_set_read_callback(a, reader_callback);
  archive_read_set_skip_callback(a, skip_callback);
  archive_read_set_callback_data(a, &buffer);

  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry = nullptr;

  for (;;) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Interleave a data_skip BEFORE reading: this forces
    // skip_unprocessed_bytes (the touched function) to run against the
    // freshly-parsed base block header state, driving the same bytes
    // through a route the generic harness never takes.
    archive_read_data_skip(a);

    // Then still drive the decompression path so the anchored
    // read_bits_16 crash site remains reachable on the vulnerable build.
    la_ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}