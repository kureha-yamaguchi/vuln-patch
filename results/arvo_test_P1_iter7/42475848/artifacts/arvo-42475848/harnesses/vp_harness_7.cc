#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// In-memory reader feeding the whole buffer in one shot, matching the
// reference harness's byte-to-API mapping.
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

// RAR5 signature marker.
static const uint8_t RAR5_MAGIC[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Encode a value as a RAR5 variable-sized integer (LEB128-style, 7 bits/byte).
static void put_varint(std::vector<uint8_t> &out, uint64_t v) {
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
  // Need at least a few bytes to carve controlling fields.
  if (size < 8)
    return 0;

  // ----------------------------------------------------------------------
  // ROUTE H4: process_base_block()
  //
  // process_base_block() reads a u32 header CRC, then a var-sized header
  // size (raw_hdr_size), bounds it to <= 2MB, forms hdr_size =
  // raw_hdr_size + hdr_size_len, calls read_ahead(hdr_size, &p) and then
  // crc32(0, p, (int) hdr_size). The root-cause assumption is that the
  // CRC region [p, p+hdr_size) lies inside the actually-available
  // read-ahead buffer. We drive that field directly from the fuzz bytes
  // and truncate the container, so read_ahead may return a buffer that is
  // smaller than the declared hdr_size (or hdr_size casts oddly through
  // (int)), making crc32 over-read.
  //
  // We take two routes into the rar5 format:
  //   (a) a harness-built RAR5 container whose base block's header-size
  //       varint is carved straight from the fuzz input (the explicit H4
  //       probe), fed via archive_read_support_format_rar5 only; and
  //   (b) the raw (data,size) container (preserving the reference
  //       harness's byte-to-API mapping so the recorded PoC still
  //       reaches the data-path region) via a second archive object.
  //
  // We call archive_read_next_header (reaching process_base_block /
  // crc32) and then archive_read_data (reaching the data-path region),
  // which no accepted harness call-set combines for this carved container.
  // ----------------------------------------------------------------------

  // Carve controlling fields from the first bytes.
  // hdr_crc : 4 bytes (the stored header CRC32 - fuzzer owns it)
  uint32_t hdr_crc = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                     ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

  // The declared header-size value (varint). Give the fuzzer the whole
  // range up toward the 2MB cap used in process_base_block, without
  // clamping to a "safe" small value. We fold several input bytes in so
  // mutations can reach both tiny and near-2MB declarations.
  uint64_t raw_hdr_size = (uint64_t)data[4] | ((uint64_t)data[5] << 8) |
                          ((uint64_t)(data[6] & 0x1f) << 16);
  // Keep it loosely near / under the 2MB sanity bound so the branch that
  // calls crc32 is reached rather than the "too large" early return.
  // (Do NOT clamp to something trivially safe; let it range 0 .. ~2MB.)
  raw_hdr_size %= (uint64_t)(2 * 1024 * 1024 + 1);

  // Build the crafted RAR5 container for the explicit H4 probe.
  // Layout: [8-byte RAR5 marker][u32 hdr_crc][varint raw_hdr_size][payload]
  // The payload (remaining fuzz bytes) is deliberately short relative to
  // the declared raw_hdr_size, so read_ahead cannot satisfy hdr_size and
  // crc32 is driven across the available buffer boundary.
  std::vector<uint8_t> container;
  container.reserve(size + 32);
  container.insert(container.end(), RAR5_MAGIC, RAR5_MAGIC + 8);

  // u32 header CRC, little-endian.
  container.push_back((uint8_t)(hdr_crc & 0xff));
  container.push_back((uint8_t)((hdr_crc >> 8) & 0xff));
  container.push_back((uint8_t)((hdr_crc >> 16) & 0xff));
  container.push_back((uint8_t)((hdr_crc >> 24) & 0xff));

  // Variable-sized header-size field, carved from the fuzz input.
  put_varint(container, raw_hdr_size);

  // Append the remainder as the (intentionally insufficient) header body.
  const uint8_t *rest = data + 8;
  size_t rest_len = size - 8;
  container.insert(container.end(), rest, rest + rest_len);

  // --- Route (a): crafted container, rar5 format only. -------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Force rar5 only: lock the dialect so process_base_block / crc32 is
      // the route in, and avoid the unrelated charset/pathname fatal-exit
      // reachable via other formats' header handling.
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        // Reaches process_base_block() -> crc32(0, p, (int) hdr_size).
        // On a deliberately-mismatching CRC this returns ARCHIVE_FATAL
        // after the crc32 call, so we do NOT proceed into process_head_file
        // / pathname-charset conversion (the unrelated __archive_errx path).
        int r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_OK && entry != NULL) {
          // Only if the crafted header actually validated do we touch the
          // data path. Keep it bounded and bail on FATAL.
          std::vector<uint8_t> out(4096, 0);
          ssize_t rd;
          int iters = 0;
          while ((rd = archive_read_data(a, out.data(), out.size())) > 0 &&
                 iters++ < 64)
            ;
        }
      }
      archive_read_free(a);
    }
  }

  // --- Route (b): raw (data,size) container, preserving the reference ----
  //     harness byte-to-API mapping so the recorded PoC still reaches the
  //     rar5 data-path region (rar5_read_data -> do_uncompress_file ->
  //     push_data -> update_crc -> crc32). Format rar5 only to keep the
  //     run fast and away from the charset path. We drive both
  //     next_header and data exactly as the reference harness does.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_format_rar5(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        ssize_t r;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          std::vector<uint8_t> out(4096, 0);
          while ((r = archive_read_data(a, out.data(), out.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}