#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: the whole input is the
  // archive payload. To bias the fuzzer into the RAR5 dialect (where the
  // run_*_filter chain lives), we ensure the RAR5 signature is present at the
  // front. The PoC already starts with the RAR5 marker, so it passes through
  // unchanged and remains a valid seed; mutated inputs that have lost the
  // signature get it re-attached so they keep driving the RAR5 parser, which
  // is where FILTER_ARM descriptors (block_start / block_length) are parsed
  // and fed to run_arm_filter via run_filter.
  std::vector<uint8_t> container;
  bool has_sig = (size >= sizeof(kRar5Sig)) &&
                 (memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);

  const uint8_t *feed_buf;
  size_t feed_len;

  if (has_sig) {
    feed_buf = data;
    feed_len = size;
  } else {
    container.reserve(size + sizeof(kRar5Sig));
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
    feed_buf = container.data();
    feed_len = container.size();
  }

  struct archive *a = NULL;

  // Mirror the reference harness's init/teardown exactly. Wrap the driving
  // calls so any library exception becomes a clean return rather than a
  // harness fault.
  try {
    a = archive_read_new();
    if (a == NULL)
      return 0;

    // Enable everything, like the reference target, but RAR5 is what we aim
    // the input at. Supporting all keeps sibling-format exploration open too.
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {feed_buf, feed_len};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
        ARCHIVE_OK) {
      archive_read_free(a);
      return 0;
    }

    std::vector<uint8_t> data_buffer(getpagesize(), 0);
    struct archive_entry *entry = NULL;

    // Drive deep: reading headers in a solid RAR5 archive forces
    // rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter,
    // which dispatches on flt->type (FILTER_ARM -> run_arm_filter). Reading
    // the data of each entry additionally exercises do_unpack -> the same
    // filter chain for non-skipped entries. We do both to open both routes
    // into the region.
    int header_iters = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        /* consume */
      }
      if (r == ARCHIVE_FATAL)
        break;

      // Bound iterations so a pathological input can't stall the fuzzer.
      if (++header_iters > 4096)
        break;
    }

    archive_read_free(a);
  } catch (...) {
    if (a != NULL) {
      try {
        archive_read_free(a);
      } catch (...) {
        // ignore
      }
    }
    return 0;
  }

  return 0;
}