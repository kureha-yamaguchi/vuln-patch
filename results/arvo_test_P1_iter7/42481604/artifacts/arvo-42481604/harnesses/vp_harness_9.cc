#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// Reader callback feeding a single in-memory buffer, draining it once.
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
static const uint8_t RAR5_SIG[8] = {
  0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Minimal vint (RAR5 variable-length integer) encoder: little-endian base-128.
static void put_vint(std::vector<uint8_t>& v, uint64_t val) {
  for (int i = 0; i < 10; ++i) {
    uint8_t b = (uint8_t)(val & 0x7f);
    val >>= 7;
    if (val) {
      v.push_back(b | 0x80);
    } else {
      v.push_back(b);
      break;
    }
  }
}

// CRC32 (standard, reflected) used by RAR5 block headers. We don't rely on
// validity for all paths, but a plausible header CRC lets the parser proceed
// further into the decode/merge path instead of bailing immediately.
static uint32_t crc32_calc(const uint8_t* p, size_t n) {
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; ++i) {
    crc ^= p[i];
    for (int k = 0; k < 8; ++k)
      crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
  }
  return crc ^ 0xFFFFFFFFu;
}

// Build a RAR5 base block (header) given its "body after the CRC+size prefix".
// Layout per RAR5 spec:
//   [CRC32 of (header_size..end)] [vint header_size] [header_type ...]
// header_size counts bytes starting AFTER the header_size field itself.
static void append_block(std::vector<uint8_t>& out,
                         const std::vector<uint8_t>& body) {
  // body already begins at "header_type" and runs to end of header
  // (not including any data area). header_size = body.size().
  std::vector<uint8_t> szfield;
  put_vint(szfield, (uint64_t)body.size());

  std::vector<uint8_t> crc_region;
  crc_region.insert(crc_region.end(), szfield.begin(), szfield.end());
  crc_region.insert(crc_region.end(), body.begin(), body.end());

  uint32_t crc = crc32_calc(crc_region.data(), crc_region.size());
  out.push_back((uint8_t)(crc & 0xff));
  out.push_back((uint8_t)((crc >> 8) & 0xff));
  out.push_back((uint8_t)((crc >> 16) & 0xff));
  out.push_back((uint8_t)((crc >> 24) & 0xff));
  out.insert(out.end(), crc_region.begin(), crc_region.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need some bytes to carve controlling fields; keep the mapping of the
  // remaining payload direct (spliced into the compressed-data area), so the
  // seed PoC's own block bytes remain meaningful.
  if (size < 8)
    return 0;

  // Carve the controlling fields explicitly, giving the fuzzer the full range.
  // These drive: whether the main header advertises a volume (forces the
  // multivolume / merge_block branch), and how the FILE block declares its
  // unpacked/packed sizes vs. the actual data present (so block_size can
  // exceed bytes_remaining and take merge_block instead of read_ahead).
  const uint8_t ctl0 = data[0];
  const uint8_t ctl1 = data[1];
  const uint8_t ctl2 = data[2];
  const uint8_t ctl3 = data[3];
  const uint8_t ctl4 = data[4];
  const uint8_t ctl5 = data[5];

  // Remainder is the owned payload: becomes the file's compressed data area,
  // which is where the RAR5 compressed block header + huffman tables + bitstream
  // live and where read_bits_16 eventually reads from.
  const uint8_t* payload = data + 6;
  size_t payload_len = size - 6;

  std::vector<uint8_t> arc;
  arc.insert(arc.end(), RAR5_SIG, RAR5_SIG + 8);

  // ---- Main archive header (header_type = 1) ----
  // Set the VOLUME flag so rar->main.volume becomes true -> process_block's
  // multivolume path (advance_multivolume / merge_block) becomes reachable.
  {
    std::vector<uint8_t> body;
    put_vint(body, 1);                 // header_type = MAIN (1)
    // header flags: bit for extra area / data area off; keep 0.
    put_vint(body, 0);                 // header flags
    // Archive flags: bit 0 = VOLUME, bit 1 = VOLUME_NUMBER present.
    // Force VOLUME on (via ctl0's low bit OR'd to 1 so it's always set here;
    // other bits fuzzer-controlled).
    uint64_t arc_flags = (uint64_t)(ctl0 | 0x01);
    put_vint(body, arc_flags);
    // If VOLUME_NUMBER flag set, a vint volume number follows.
    if (arc_flags & 0x02) {
      put_vint(body, (uint64_t)ctl1);
    }
    append_block(arc, body);
  }

  // ---- File header (header_type = 2) with a declared data area ----
  // We declare a packed/compressed data size (the "data area") that is LARGER
  // than the bytes actually present after this header in the archive, so that
  // during decode, block_size parsed from the compressed block header exceeds
  // file.bytes_remaining and process_block dives into merge_block.
  {
    std::vector<uint8_t> body;
    put_vint(body, 2);                 // header_type = FILE (2)

    // header flags: bit 1 (0x02) = DATA area present (packed size vint follows
    // in the base block header fields below as data_size).
    uint64_t hdr_flags = 0x02;         // data area present
    put_vint(body, hdr_flags);

    // data_size (packed size of the data area). Make it generous but bounded
    // so the parser believes a large compressed region exists even though we
    // supply fewer actual bytes -> forces multivolume merge accounting.
    uint64_t declared_data_size =
        (uint64_t)payload_len + (uint64_t)(((ctl2 << 8) | ctl3) & 0x3fff);
    if (declared_data_size == 0) declared_data_size = 1;
    put_vint(body, declared_data_size);

    // file flags
    put_vint(body, (uint64_t)(ctl4 & 0x0f));
    // unpacked size
    uint64_t unp = (uint64_t)payload_len + (uint64_t)ctl5 + 1;
    put_vint(body, unp);
    // attributes
    put_vint(body, 0);
    // compression info: version/method/dict. Low 6 bits = version,
    // bits 7..9 = method (nonzero => compressed path, not stored),
    // bits 10..13 = dict size. Derive from control bytes but force
    // a compressed method so do_uncompress_file is used.
    uint64_t comp_info =
        (uint64_t)0x20 |                       // version bits
        ((uint64_t)((ctl2 >> 1) & 0x07) << 7) |// method (force nonzero below)
        ((uint64_t)(ctl3 & 0x0f) << 10);       // dict size
    comp_info |= (0x01u << 7);                  // ensure method != 0 (compressed)
    put_vint(body, comp_info);
    // host OS
    put_vint(body, 0);
    // name length + name
    const char* nm = "f";
    put_vint(body, 1);
    body.push_back((uint8_t)nm[0]);

    append_block(arc, body);
  }

  // ---- Compressed data area: the fuzzer-owned payload ----
  // This is parsed as the RAR5 compressed block header + (optional) huffman
  // tables + bitstream. By declaring data_size larger than what we append,
  // bytes_remaining will be driven toward the merge branch during decode.
  arc.insert(arc.end(), payload, payload + payload_len);

  // Deliberately DO NOT append a full second-volume / END block here: we want
  // the merge path to attempt to satisfy a block spanning beyond the available
  // data, exercising merge_block's buffer accounting (H7).

  // ---- Drive the library through a distinct route ----
  struct archive *a = archive_read_new();
  if (!a) return 0;

  // New route: use the rar5-specific format registration instead of
  // support_format_all, plus filter_all for any wrapping.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {arc.data(), arc.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  for (;;) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Primary route: stream the data via archive_read_data_block, which calls
    // through rar5_read_data -> do_unpack -> uncompress_file -> ... ->
    // process_block (the multivolume/merge_block branch) -> do_uncompress_block
    // -> decode_number -> read_bits_16. Re-entrant block reads keep the decoder
    // consuming from the merged buffer.
    const void *block;
    size_t block_size;
    int64_t offset;
    int drained = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size, &offset))
           == ARCHIVE_OK) {
      if (++drained > 4096)
        break;  // bound per-input work
      if (block_size == 0)
        continue;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Also drive the skip path (rar5_read_data_skip -> rar5_read_data) which
    // re-enters the same decode machinery over any leftover compressed data.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}