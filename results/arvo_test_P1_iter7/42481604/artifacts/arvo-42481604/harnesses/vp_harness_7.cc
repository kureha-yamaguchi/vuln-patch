#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// In-memory reader callback, same bytes-to-API mapping as the reference
// harness: hand the whole buffer to the library in one shot.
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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a few bytes of payload beyond the signature to shape
  // the compressed block + filter header fields that parse_filter reads.
  if (size < 16)
    return 0;

  // Carve a one-byte "mode selector" from the input: this does NOT clamp
  // any decoder field; it only chooses which public entry path we drive the
  // same RAR5 stream through, so the fuzzer can explore both the
  // read_data_skip (skip-mode) route into rar5_read_data/do_unpack and the
  // ordinary read_data route.
  const uint8_t mode = data[0];

  // Build the container in the harness: emit the fixed RAR5 magic so the
  // library immediately selects the rar5 reader, then splice the fuzz bytes
  // (minus the one selector byte) as the body. This lets the fuzzer own the
  // block header / filter header bits that parse_filter decodes with
  // read_bits_16, starting inside the right dialect.
  std::vector<uint8_t> container;
  container.reserve(sizeof(kRar5Sig) + (size - 1));
  container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

  // The recorded PoC itself begins with the RAR5 signature. If the mutated
  // input already carries the signature in its body, keep the body verbatim
  // so the seed maps 1:1; otherwise prepend our emitted signature. Detect by
  // checking whether the post-selector bytes start with the magic.
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  if (body_len >= sizeof(kRar5Sig) &&
      memcmp(body, kRar5Sig, sizeof(kRar5Sig)) == 0) {
    // Body is already a full RAR5 stream (the seed case). Drop the magic we
    // just appended and use the body as-is.
    container.clear();
    container.insert(container.end(), body, body + body_len);
  } else {
    container.insert(container.end(), body, body + body_len);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // NEW ROUTE: restrict to the rar5 format reader explicitly, plus filters,
  // so we spend every input inside the touched region instead of letting the
  // generic format autodetector wander elsewhere.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  // Also enable the general format registrations as a fallback so inputs that
  // the strict rar5 opener rejects can still parse (keeps coverage broad).
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry = NULL;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Divergence from the reference harness: we route the SAME parsed state
    // through different entry points depending on the carved selector.
    //
    //  - Even selector: drive archive_read_data_skip, which lands in
    //    rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file
    //    -> ... -> process_block -> do_uncompress_block, exercising the filter
    //    decode path (parse_filter / parse_filter_data via code 256) in
    //    skip-mode. This is a public entry point not used by accepted
    //    harnesses.
    //
    //  - Odd selector: pump archive_read_data (the anchor mapping), so the
    //    recorded PoC still reaches read_bits_16 the original way, while the
    //    skip route explores the sibling.
    if ((mode & 1) == 0) {
      // Skip route first — this reaches the same decode chain with a distinct
      // caller (rar5_read_data_skip) before any anchored read_data call.
      int sk = archive_read_data_skip(a);
      if (sk == ARCHIVE_FATAL)
        break;
      // Then also pull data to keep driving subsequent blocks.
      la_ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      la_ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
      // After consuming, exercise the skip entry on any following entry too.
      int sk = archive_read_data_skip(a);
      if (sk == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}