#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// H2: drive archive_read_data over a RAR5 compressed entry that carries a
// filter definition, so push_data_ready -> update_crc -> crc32 is reached
// along the run_filter/apply_filters path. The root cause is that the
// window/block offsets and the (buf,size) handed to crc32 are never validated
// against the window buffer; a filter whose block_start/length and the entry's
// window-size / unpacked_size combine to an out-of-range region drives crc32
// past the end of (or from a NULL/undersized) window.
//
// We wrap the fuzz bytes in a minimal RAR5 container framing so libarchive's
// RAR5 reader is selected immediately, then splice the fuzz payload directly
// into the body where the compressed stream, filter definitions, window-size
// and unpacked_size fields live. The fuzzer owns those fields so it can reach
// the H2 site without re-discovering the whole dialect, while the recorded PoC
// (which already begins "Rar!...") still passes through as a valid seed via the
// raw-pass fallback below.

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

// The RAR5 signature libarchive looks for.
static const uint8_t RAR5_MAGIC[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

// Run one archive_read session over a given byte buffer, draining all data
// from every entry so the uncompress / filter / crc32 path is exercised.
static void run_session(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Guard against pathological archives with huge entry counts.
    if (++header_count > 64)
      break;

    la_ssize_t r;
    // Drain data for this entry; this is the call chain that reaches
    // rar5_read_data -> uncompress_file -> do_uncompress_file ->
    // push_window_data -> push_data -> push_data_ready -> update_crc -> crc32,
    // and also run_filter -> push_data_ready for the H2 variant.
    size_t drains = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      if (++drains > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  // 1) Anchor pass: feed the input exactly as the reference harness does.
  //    This keeps the recorded RAR5 PoC a valid, replayable seed (it already
  //    starts with the RAR5 magic), and lets libFuzzer mutate the full range
  //    of the real compressed stream / filter / window-size fields.
  run_session(data, size);

  // 2) Explore pass: force the RAR5 dialect by prepending the exact magic and
  //    splicing the remaining fuzz bytes straight into the body. If the input
  //    already is a RAR5 stream this just re-frames it with a fresh marker;
  //    otherwise it drops the fuzzer directly inside the RAR5 reader so the
  //    filter / window / unpacked_size fields it carves become live without
  //    first having to reproduce the whole container preamble.
  {
    // Carve a small "spin" count from the leading bytes so the fuzzer can
    // vary how aggressively we re-enter; this opens re-entrant use of the
    // same parsed state through the public API.
    const uint8_t spin = (uint8_t)(data[0] & 0x03);
    const uint8_t *body = data;
    size_t body_len = size;

    // If the input doesn't already start with the RAR5 magic, build a buffer
    // that does, using the fuzz bytes as the body after the marker.
    bool has_magic =
        (size >= sizeof(RAR5_MAGIC)) &&
        (memcmp(data, RAR5_MAGIC, sizeof(RAR5_MAGIC)) == 0);

    std::vector<uint8_t> framed;
    if (!has_magic) {
      framed.reserve(sizeof(RAR5_MAGIC) + size);
      framed.insert(framed.end(), RAR5_MAGIC, RAR5_MAGIC + sizeof(RAR5_MAGIC));
      // Skip the first byte (used as spin) so mutations shift the body.
      framed.insert(framed.end(), data + 1, data + size);
      body = framed.data();
      body_len = framed.size();
    }

    for (uint8_t i = 0; i <= spin; ++i) {
      run_session(body, body_len);
    }
  }

  return 0;
}