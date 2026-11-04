#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// In-memory reader callback (same bytes->API mapping as the reference harness).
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

// --- Minimal RAR5 container builders -------------------------------------
//
// We want to reach process_block -> parse_tables -> read_bits_16 with a
// compressed block whose header sets the "table present" bit and whose
// block body is short, so the table-loading bit reader over-reads.
//
// We emit:
//   - RAR5 signature
//   - a MAIN archive header
//   - a FILE header marking a compressed (method>0) entry, ASCII name
//   - the file data stream: compressed block header + (truncated) table bytes
//
// The RAR5 block CRC byte + flags come from the fuzz input, so the fuzzer
// can steer block_size / table-present / bit_size fields directly.

static void put_vint(std::vector<uint8_t>& v, uint64_t val) {
  // RAR5 variable-length integer: 7 bits per byte, MSB = continuation.
  for (;;) {
    uint8_t b = val & 0x7f;
    val >>= 7;
    if (val) {
      v.push_back(b | 0x80);
    } else {
      v.push_back(b);
      break;
    }
  }
}

// CRC32 (RAR5 uses standard zlib/CRC32 for header CRCs).
static uint32_t crc32_calc(const uint8_t* p, size_t n) {
  static uint32_t table[256];
  static bool init = false;
  if (!init) {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++)
        c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      table[i] = c;
    }
    init = true;
  }
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; i++)
    crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
  return crc ^ 0xFFFFFFFFu;
}

static void le32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back(x & 0xff);
  v.push_back((x >> 8) & 0xff);
  v.push_back((x >> 16) & 0xff);
  v.push_back((x >> 24) & 0xff);
}

// Append a RAR5 base block: CRC32(size+type+flags+...) prepended.
// header_body = [header_size vint][type vint][flags vint][...fields...]
// The stored CRC covers from header_size vint through end of body.
static void append_block(std::vector<uint8_t>& out,
                         const std::vector<uint8_t>& body) {
  uint32_t crc = crc32_calc(body.data(), body.size());
  le32(out, crc);
  out.insert(out.end(), body.begin(), body.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus some payload for the table bytes.
  if (size < 8)
    return 0;

  // Carve controlling fields from the fuzz input. Give the fuzzer the full
  // range of the compressed block header bytes (block header flags, block
  // size, CRC byte) and the table bitstream.
  const uint8_t blk_flags   = data[0];        // RAR5 compressed block header byte
  const uint8_t blk_crc     = data[1];        // block header CRC byte
  // block_size low byte(s): let the fuzzer choose a small block size so the
  // table loader runs out of bytes near the end.
  uint8_t blk_size_lo       = data[2];
  // The remaining bytes become the data stream payload (table bytes etc.).
  const uint8_t* payload    = data + 3;
  size_t payload_len        = size - 3;

  std::vector<uint8_t> file;

  // 1) RAR5 signature: "Rar!\x1a\x07\x01\x00"
  static const uint8_t sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};
  file.insert(file.end(), sig, sig + 8);

  // 2) MAIN archive header.
  // body = [hdr_size vint][type=1 vint][flags vint][extra? skip]
  {
    std::vector<uint8_t> body;
    std::vector<uint8_t> inner;
    put_vint(inner, 1);   // type = MAIN
    put_vint(inner, 0);   // header flags = 0 (no extra, no data)
    put_vint(inner, 0);   // archive flags = 0 (not multivolume/solid)
    // header_size is the size of everything after the header_size vint itself.
    put_vint(body, inner.size());
    body.insert(body.end(), inner.begin(), inner.end());
    append_block(file, body);
  }

  // 3) FILE header: compressed, ASCII name (avoid UTF-8 pathname path).
  //    body = [hdr_size][type=2][header_flags (has DATA)]
  //           [data_size][file_flags][unpacked_size][attr]
  //           [compression_info][host_os][name_len][name]
  //
  //    The DATA area after the header is the compressed stream.
  std::vector<uint8_t> datastream;

  // Build the compressed data stream for the file:
  //   compressed_block_header: a single flags byte whose bits encode
  //     - table-present (bit)
  //     - byte-count for block_size
  //     - bit_size
  //   followed by block_size byte(s), then the (short) table bytes.
  //
  // We set the raw block header flags from the fuzz input so parse_block_header
  // and bf_is_table_present steer freely, but force at least 1 block-size byte.
  {
    // compressed_block_header is 2 bytes in RAR5: [block_flags][block_flags2]
    // parse_block_header reads header based on bf_byte_count. We pass the
    // fuzzer-chosen flags byte, then a CRC byte, then a small block_size.
    datastream.push_back(blk_flags);   // block flags (table present / bit size / byte count)
    datastream.push_back(blk_crc);     // header CRC-ish byte parse_block_header validates
    datastream.push_back(blk_size_lo); // block_size byte (kept small)

    // Append whatever payload the fuzzer provides as the (possibly short)
    // table bitstream. Deliberately keep it short so the bit reader in
    // parse_tables / read_bits_16 can over-read past cur_block_size.
    size_t copy = payload_len;
    if (copy > 64) copy = 64;   // keep the stream short to stress near-end reads
    datastream.insert(datastream.end(), payload, payload + copy);
  }

  {
    std::vector<uint8_t> inner;
    put_vint(inner, 2);   // type = FILE
    // header flags: bit 0x0002 = data present (DATA area follows header).
    put_vint(inner, 0x0002);
    put_vint(inner, datastream.size()); // data_size
    put_vint(inner, 0);   // file flags = 0 (no unpacked size unknown, no crc)
    put_vint(inner, 64);  // unpacked_size (arbitrary, forces decompress attempt)
    put_vint(inner, 0);   // attributes
    // compression info: method != 0 => compressed; version/method/dict bits.
    // Low 6 bits = version(0) ; bit for solid; bits for method; dict size bits.
    // Encode a nonzero method so rar5 takes the decompression path.
    put_vint(inner, 0x0020); // method/version word -> compressed
    put_vint(inner, 0);   // host OS
    // name: short ASCII, avoids archive_entry_update_pathname_utf8 abort path.
    const char* name = "f";
    put_vint(inner, (uint64_t)strlen(name));
    inner.insert(inner.end(), name, name + strlen(name));

    std::vector<uint8_t> body;
    put_vint(body, inner.size());
    body.insert(body.end(), inner.begin(), inner.end());
    append_block(file, body);

    // DATA area follows the FILE base block.
    file.insert(file.end(), datastream.begin(), datastream.end());
  }

  // ---- Drive the real public API ----
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only enable the RAR5 format; avoids other format probes going down the
  // generic pathname-decoding path and keeps us in the touched region.
  archive_read_support_format_rar5(a);

  Buffer buffer = { file.data(), file.size() };
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;
  int ret = archive_read_next_header(a, &entry);
  if (ret == ARCHIVE_OK || ret == ARCHIVE_WARN) {
    // Route into process_block -> parse_tables -> read_bits_16 via the
    // decompression path triggered by reading data from the compressed entry.
    std::vector<uint8_t> out(4096, 0);
    for (int i = 0; i < 4; i++) {
      la_ssize_t r = archive_read_data(a, out.data(), out.size());
      if (r <= 0)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}