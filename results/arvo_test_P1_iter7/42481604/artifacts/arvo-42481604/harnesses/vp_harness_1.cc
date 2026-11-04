#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H2: read_consume_bits — reached through the RAR5 match-copy decode path.
//
// Route: archive_read_data() -> rar5_read_data -> ... -> do_uncompress_block
// -> (num >= 262, dbits in [1,3]) -> read_consume_bits -> read_bits_16, where
// the bit cursor (in_addr/bit_addr) sits near the end of a crafted/trimmed
// compressed block so that read_bits_16's 3-byte read runs off the end of the
// block buffer allocated by read_ahead / merge_block.
//
// We keep the reference harness's bytes->API mapping (whole input fed to the
// in-memory reader, no length prefix, no re-encoding). The recorded PoC is a
// RAR5 container, so feeding it unchanged still exercises the same parser. We
// additionally prepend a fixed RAR5 signature when the fuzzer hasn't supplied
// one, so mutated inputs stay inside the RAR5 dialect and dive straight into
// the compressed-block decode path instead of being rejected up front.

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
static const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Build the input container. If the fuzzer already produced a RAR5
  // signature at the start (as the seed PoC does), pass the bytes through
  // verbatim so the mapping matches the reference harness exactly. Otherwise,
  // splice a RAR5 signature in front so mutated payloads still start inside
  // the RAR5 parser and reach the compressed-block decode region.
  std::vector<uint8_t> container;
  bool has_magic =
      (size >= sizeof(kRar5Magic)) &&
      (memcmp(data, kRar5Magic, sizeof(kRar5Magic)) == 0);

  if (has_magic) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Magic) + size);
    container.insert(container.end(), kRar5Magic,
                     kRar5Magic + sizeof(kRar5Magic));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Keep RAR5 in scope; enabling all formats/filters also lets the raw PoC
  // flow through the normal detection path exactly like the reference target.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = NULL;

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the decompressor repeatedly on this entry: each archive_read_data
    // call pushes the RAR5 unpacker through process_block / do_uncompress_block
    // and, for match codes (num >= 262) with small distance slots, into
    // read_consume_bits -> read_bits_16 near the end of the block buffer.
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