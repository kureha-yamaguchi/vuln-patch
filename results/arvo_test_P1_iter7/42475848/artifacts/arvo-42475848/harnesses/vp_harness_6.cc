#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4: process_base_block route into crc32.
//
// process_base_block() reads a u32 header CRC, then a var-sized header-size
// field, sanity-checks it against 2MB, then does:
//     read_ahead(a, hdr_size, &p);
//     computed_crc = (uint32_t) crc32(0, p, (int) hdr_size);
// The assumption is that read_ahead returned exactly hdr_size readable bytes
// and that the (int) cast of hdr_size does not distort the length relative to
// the buffer actually made available. We drive the header-size varint and the
// total available file length directly from the fuzz bytes so the CRC region
// can be made to disagree with the bytes the reader actually has.
//
// This is the HEADER path (archive_read_next_header), not the data path that
// the recorded PoC exercises, so it opens a distinct route into crc32.
//
// To avoid the unrelated iconv/charset fatal-exit bug in
// archive_entry_update_pathname_utf8 (reached while handling a FILE header's
// pathname), we only build a raw base block header and keep the file
// truncated / without a valid parseable FILE entry body: we want the crc32
// call to happen on the header buffer before any pathname processing.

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
static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                    0x07, 0x01, 0x00};

// Encode a value as a RAR5 variable-length integer (7 bits/byte, LSB first,
// high bit = continuation).
static void append_varint(std::vector<uint8_t> &out, uint64_t v) {
  for (int i = 0; i < 10; i++) {
    uint8_t b = (uint8_t)(v & 0x7f);
    v >>= 7;
    if (v) {
      out.push_back(b | 0x80);
    } else {
      out.push_back(b);
      break;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes.
  if (size < 8)
    return 0;

  // Carve controlling fields from the first bytes.
  // hdr_crc: 32-bit header CRC the library compares against.
  uint32_t hdr_crc;
  memcpy(&hdr_crc, data, 4);

  // header-size varint value: give the fuzzer the whole range by assembling
  // a value from 3 bytes -- let it climb toward and past the 2MB sanity cap
  // and into regions where (int) hdr_size casting matters.
  uint32_t hdr_size_val =
      (uint32_t)data[4] | ((uint32_t)data[5] << 8) | ((uint32_t)data[6] << 16);

  // Payload budget byte: controls how much actual header payload we splice in,
  // so the fuzzer owns whether read_ahead can satisfy the declared size.
  uint32_t payload_want = data[7];

  const uint8_t *rest = data + 8;
  size_t rest_len = size - 8;

  std::vector<uint8_t> file;
  file.reserve(16 + rest_len + 16);

  // 1) RAR5 signature so the format detector selects rar5.
  file.insert(file.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

  // RAR5 requires a main archive header before the file header normally, but
  // process_base_block is the generic base-block parser invoked for every
  // block (main header included). The very first base block after the
  // signature goes through process_base_block -> crc32 over the header bytes.
  // So we emit a single crafted base block directly.

  // 2) Base block: u32 hdr_crc, then var-sized header-size, then header body.
  file.push_back((uint8_t)(hdr_crc & 0xff));
  file.push_back((uint8_t)((hdr_crc >> 8) & 0xff));
  file.push_back((uint8_t)((hdr_crc >> 16) & 0xff));
  file.push_back((uint8_t)((hdr_crc >> 24) & 0xff));

  // header-size varint (this is raw_hdr_size as read by read_var_sized).
  append_varint(file, (uint64_t)hdr_size_val);

  // Splice in some real header payload bytes from the remaining fuzz data.
  // The amount we actually place can be much smaller than the declared
  // hdr_size, so read_ahead's buffer vs. the crc32 length can diverge.
  size_t avail_payload = rest_len;
  size_t place = payload_want;
  if (place > avail_payload)
    place = avail_payload;
  file.insert(file.end(), rest, rest + place);

  // Optionally append the remaining fuzz bytes too, so mutations can grow the
  // readable region (and the fuzzer can discover sizes that satisfy or defeat
  // read_ahead for the declared header size).
  if (place < avail_payload) {
    file.insert(file.end(), rest + place, rest + avail_payload);
  }

  // Drive the library.
  static bool inited = false;
  (void)inited;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only enable the rar5 format so we stay inside the targeted region and do
  // not wander into unrelated format parsers.
  archive_read_support_format_rar5(a);

  Buffer buffer = {file.data(), file.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Header parsing drives process_base_block -> read_ahead -> crc32 over the
  // declared hdr_size region. We stop after the first header to avoid driving
  // the pathname/charset conversion stage of a full FILE entry, which hosts an
  // unrelated fatal-exit bug. A single next_header is enough to force the
  // base-block CRC computation we are probing.
  struct archive_entry *entry = NULL;
  (void)archive_read_next_header(a, &entry);

  archive_read_free(a);
  return 0;
}