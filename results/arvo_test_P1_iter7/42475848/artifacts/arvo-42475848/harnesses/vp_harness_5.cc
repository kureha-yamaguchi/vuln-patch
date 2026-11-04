#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// In-memory reader callback, one-shot like the reference harness.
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

// RAR5 signature: "Rar!\x1A\x07\x01\x00"
static const uint8_t RAR5_MAGIC[8] = {
  0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Append a RAR5 variable-length integer (little-endian base-128).
static void append_varint(std::vector<uint8_t>& out, uint64_t v) {
  for (;;) {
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
  // We need at least a few control bytes to carve the fields that matter.
  // Layout of carved controls:
  //   bytes[0..3]  : crafted stored header CRC32 (fed verbatim as the
  //                  base-block's expected CRC — crc32() over p must still
  //                  be computed before the compare, so this does not gate us)
  //   bytes[4..11] : the declared base-block header-size value (64-bit LE).
  //                  The library caps raw_hdr_size at 2MB, so the interesting
  //                  window is [1 .. 2*1024*1024]. We give libFuzzer the whole
  //                  range and let it discover the boundary; values > 2MB are
  //                  rejected cleanly by the library (not a crash).
  //   byte[12]     : "truncation" selector — how much of the following payload
  //                  actually ends up in the archive after the header-size
  //                  field, so read_ahead() may or may not have hdr_size bytes.
  //   rest         : raw payload bytes spliced in as the header body + stream.
  if (size < 16)
    return 0;

  uint32_t crafted_crc =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

  uint64_t decl_hdr_size = 0;
  for (int i = 0; i < 8; i++)
    decl_hdr_size |= (uint64_t)data[4 + i] << (8 * i);

  uint8_t trunc_sel = data[12];

  const uint8_t *payload = data + 13;
  size_t payload_len = size - 13;

  // Build a RAR5 container in the harness so the fuzzer starts inside the
  // right dialect. The first block after the magic is the "base block":
  //   [u32 CRC][varint raw_hdr_size][header body ...]
  // process_base_block() reads the u32 CRC, then reads raw_hdr_size as a
  // varint, caps it at 2MB, computes hdr_size = raw_hdr_size + hdr_size_len,
  // then does read_ahead(a, hdr_size, &p) and crc32(0, p, (int)hdr_size).
  // The assumption under test: that read_ahead returned hdr_size bytes and
  // that (int)hdr_size is a sane length for the crc32 over-read.
  std::vector<uint8_t> archive;
  archive.reserve(size + 32);

  // RAR5 magic.
  archive.insert(archive.end(), RAR5_MAGIC, RAR5_MAGIC + sizeof(RAR5_MAGIC));

  // Base block: crafted CRC32 (little-endian u32 as read_u32 expects).
  archive.push_back((uint8_t)(crafted_crc & 0xff));
  archive.push_back((uint8_t)((crafted_crc >> 8) & 0xff));
  archive.push_back((uint8_t)((crafted_crc >> 16) & 0xff));
  archive.push_back((uint8_t)((crafted_crc >> 24) & 0xff));

  // Declared header size as a RAR5 varint. Clamp only to a value that the
  // varint encoder can emit without being absurd, but keep the whole
  // 0..~2MB+ range exposed so the fuzzer can straddle the 2MB cap and the
  // truncation boundary where read_ahead can't supply hdr_size bytes.
  uint64_t enc_hdr_size = decl_hdr_size;
  // Keep encoding bounded (avoid pathological multi-MB varint bodies that
  // only slow the fuzzer); 0xFFFFFFFF easily exceeds the 2MB cap too.
  if (enc_hdr_size > 0xFFFFFFFFULL)
    enc_hdr_size = 0xFFFFFFFFULL;
  append_varint(archive, enc_hdr_size);

  // Now splice the payload as the header body. The key variant: we may NOT
  // append enough bytes to satisfy the declared hdr_size, so read_ahead sees
  // a short buffer. We control how many payload bytes we actually attach via
  // trunc_sel, letting the fuzzer trade off "fully present" vs "truncated".
  size_t attach = payload_len;
  // trunc_sel in [0..255] scales how much of the payload we keep, so the
  // fuzzer can shrink the real body while the declared size stays large.
  if (payload_len > 0) {
    // Map trunc_sel to a kept-length between 0 and payload_len.
    attach = (size_t)(((uint64_t)trunc_sel * (uint64_t)payload_len) / 255u);
  }
  archive.insert(archive.end(), payload, payload + attach);

  // Drive the real public API. We only parse headers here — we deliberately
  // do NOT call archive_read_data on the resulting entries, to avoid the
  // unrelated iconv/charset fatal-exit path in pathname handling. Reaching
  // process_base_block -> crc32 happens entirely during
  // archive_read_next_header for the RAR5 format.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Enable only the RAR5 format to steer directly into process_base_block,
  // and avoid other formats' header/charset paths. No filter_all either, so
  // we stay in the raw RAR5 reader rather than a decompression filter.
  archive_read_support_format_rar5(a);

  Buffer buffer = { archive.data(), archive.size() };
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
      ARCHIVE_OK) {
    struct archive_entry *entry = nullptr;
    // A single header read is enough to run process_base_block's crc32 over
    // the (possibly short / huge-declared) header region. We stop before any
    // data extraction to keep clear of the charset defect.
    int r = archive_read_next_header(a, &entry);
    (void)r;
  }

  archive_read_free(a);
  return 0;
}