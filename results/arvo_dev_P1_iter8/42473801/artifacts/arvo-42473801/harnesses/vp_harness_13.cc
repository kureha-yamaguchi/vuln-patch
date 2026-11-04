#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader that serves the whole buffer in one shot.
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
static const uint8_t RAR5_SIG[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

// Append a RAR5 vint (variable-sized integer, 7 bits per byte, LSB first).
static void put_vint(std::vector<uint8_t> &v, uint64_t val) {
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

// crc32 provided by zlib / libarchive's own crc; we pull libarchive's symbol via
// archive.h is not exposing it, so use a small inline CRC32 to compute header
// CRC. This matches the standard CRC32 (poly 0xEDB88320) that libarchive uses.
static uint32_t crc32_calc(const uint8_t *p, size_t n) {
  static uint32_t table[256];
  static bool init = false;
  if (!init) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k)
        c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      table[i] = c;
    }
    init = true;
  }
  uint32_t crc = 0 ^ 0xffffffffu;
  for (size_t i = 0; i < n; ++i)
    crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
  return crc ^ 0xffffffffu;
}

// Flags
enum {
  HFL_EXTRA_DATA  = 0x0001,
  HFL_DATA        = 0x0002,
  HFL_SPLIT_BEFORE= 0x0008,
  HFL_SPLIT_AFTER = 0x0004,
};

// Append a base block (CRC + hdr_size vint + header bytes) to the container.
// `body` is the header content starting from header_id through the end of the
// header (not including any data area). The function computes the CRC over the
// bytes that process_base_block checksums: hdr_size_len-prefixed region.
static void append_block(std::vector<uint8_t> &out,
                         const std::vector<uint8_t> &header_body,
                         const std::vector<uint8_t> &data_area) {
  // header_body is everything after the hdr_size field: header_id, flags, ...
  // Build the CRC-covered region: hdr_size (vint) + header_body.
  std::vector<uint8_t> sized;
  put_vint(sized, header_body.size());
  // sized now holds the hdr_size vint. The CRC in process_base_block is
  // computed over read_ahead(hdr_size) where hdr_size = raw_hdr_size +
  // hdr_size_len, i.e. over [hdr_size_vint .. end of header_body].
  std::vector<uint8_t> crc_region;
  crc_region.insert(crc_region.end(), sized.begin(), sized.end());
  crc_region.insert(crc_region.end(), header_body.begin(), header_body.end());

  uint32_t crc = crc32_calc(crc_region.data(), crc_region.size());

  // Emit: CRC32 (4 bytes LE), then crc_region, then data_area.
  out.push_back((uint8_t)(crc & 0xff));
  out.push_back((uint8_t)((crc >> 8) & 0xff));
  out.push_back((uint8_t)((crc >> 16) & 0xff));
  out.push_back((uint8_t)((crc >> 24) & 0xff));
  out.insert(out.end(), crc_region.begin(), crc_region.end());
  out.insert(out.end(), data_area.begin(), data_area.end());
}

// Build a HEAD_MAIN block with the volume flag set.
static void append_main(std::vector<uint8_t> &out, uint16_t vol_flags) {
  std::vector<uint8_t> body;
  put_vint(body, 0x01);          // header_id = HEAD_MAIN
  put_vint(body, 0x0000);        // header_flags (none)
  // Archive flags field (vint). bit0 = volume.
  put_vint(body, vol_flags);     // archive flags: set volume bit (0x01)
  append_block(out, body, {});
}

// Build a HEAD_FILE block driven by fuzz-controlled fields for the split /
// filter path (H8: multi-volume split that invokes merge_block).
static void append_file(std::vector<uint8_t> &out,
                        size_t header_flags,
                        uint64_t file_flags,
                        uint64_t unpacked_size,
                        uint64_t comp_info,
                        const std::vector<uint8_t> &payload) {
  std::vector<uint8_t> body;
  put_vint(body, 0x02);          // header_id = HEAD_FILE
  put_vint(body, header_flags);  // header_flags: may contain SPLIT_BEFORE/AFTER + DATA
  // If HFL_DATA, process_base_block/process_head_file reads a data size vint.
  if (header_flags & HFL_DATA) {
    put_vint(body, payload.size()); // packed data size
  }
  put_vint(body, file_flags);    // file flags
  put_vint(body, unpacked_size); // unpacked size
  put_vint(body, 0x0000);        // attributes
  put_vint(body, comp_info);     // compression information
  put_vint(body, 0x0000);        // host OS
  // name length + name
  const char *name = "f";
  put_vint(body, 1);
  body.push_back((uint8_t)name[0]);

  append_block(out, body, payload);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to drive the split/filter fields; the rest is payload.
  if (size < 16)
    return 0;

  // Carve controlling fields — do NOT clamp them to "safe" values; give the
  // fuzzer the full range so merge_block / apply_filters see inconsistent
  // split/window/length state.
  size_t off = 0;
  uint8_t  first_flags  = data[off++];      // split flags for volume 1 file
  uint8_t  second_flags = data[off++];      // split flags for volume 2 file
  uint64_t unpacked1 = data[off] | ((uint64_t)data[off+1] << 8) |
                       ((uint64_t)data[off+2] << 16) |
                       ((uint64_t)data[off+3] << 24);
  off += 4;
  uint64_t unpacked2 = data[off] | ((uint64_t)data[off+1] << 8) |
                       ((uint64_t)data[off+2] << 16) |
                       ((uint64_t)data[off+3] << 24);
  off += 4;
  uint64_t comp_info1 = data[off] | ((uint64_t)data[off+1] << 8);
  off += 2;
  uint64_t comp_info2 = data[off] | ((uint64_t)data[off+1] << 8);
  off += 2;

  // Remaining bytes become the compressed payload, split between two volumes.
  const uint8_t *rest = data + off;
  size_t rest_len = size - off;
  size_t split = rest_len ? (rest[0] % (rest_len + 1)) : 0;
  const uint8_t *p1 = rest;
  size_t len1 = split;
  const uint8_t *p2 = rest + split;
  size_t len2 = rest_len - split;

  std::vector<uint8_t> payload1(p1, p1 + len1);
  std::vector<uint8_t> payload2(p2, p2 + len2);

  // Compose header flags. Force the DATA flag so a data area follows, and
  // honour the fuzzer's split-before/split-after choices so merge_block is
  // reached when the second volume continues the first file.
  size_t hflags1 = HFL_DATA;
  if (first_flags & 0x01) hflags1 |= HFL_SPLIT_AFTER;
  if (first_flags & 0x02) hflags1 |= HFL_SPLIT_BEFORE;

  size_t hflags2 = HFL_DATA;
  if (second_flags & 0x01) hflags2 |= HFL_SPLIT_AFTER;
  if (second_flags & 0x02) hflags2 |= HFL_SPLIT_BEFORE;

  // Build two concatenated RAR5 volumes.
  std::vector<uint8_t> container;

  // --- Volume 1 ---
  container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
  append_main(container, /*volume bit*/ 0x01);
  append_file(container, hflags1, /*file_flags*/ first_flags,
              unpacked1, comp_info1, payload1);

  // --- Volume 2 (concatenated, second RaR! signature as in the PoC) ---
  container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
  append_main(container, /*volume bit*/ 0x01);
  append_file(container, hflags2, /*file_flags*/ second_flags,
              unpacked2, comp_info2, payload2);

  // Also splice a slice of the raw fuzz bytes at the tail so mutation can push
  // arbitrary trailing records / corrupt the split boundary directly.
  container.insert(container.end(), data, data + (size < 64 ? size : 64));

  // --- Drive the real public API, taking the archive_read_data_block route
  //     (a different data-reading entry point than the reference harness). ---
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};

  int r;
  try {
    r = archive_read_open(a, &buffer, NULL, reader_callback, NULL);
  } catch (...) {
    archive_read_free(a);
    return 0;
  }
  if (r != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;
  int header_count = 0;
  while (header_count < 8) {
    int hr;
    try {
      hr = archive_read_next_header(a, &entry);
    } catch (...) {
      archive_read_free(a);
      return 0;
    }
    if (hr != ARCHIVE_OK)
      break;
    header_count++;

    // Record the declared size for a metamorphic oracle.
    la_int64_t declared = 0;
    try {
      if (archive_entry_size_is_set(entry))
        declared = archive_entry_size(entry);
    } catch (...) {
      archive_read_free(a);
      return 0;
    }

    // Consume the entry's data via the block API (distinct route into
    // rar5_read_data / do_uncompress_file / apply_filters / run_filter).
    la_int64_t total_read = 0;
    for (;;) {
      const void *block = NULL;
      size_t bsize = 0;
      la_int64_t boffset = 0;
      int dr;
      try {
        dr = archive_read_data_block(a, &block, &bsize, &boffset);
      } catch (...) {
        archive_read_free(a);
        return 0;
      }
      if (dr == ARCHIVE_EOF)
        break;
      if (dr != ARCHIVE_OK && dr != ARCHIVE_WARN)
        break;
      total_read += (la_int64_t)bsize;
      if (total_read > (la_int64_t)(1 << 26))  // 64MB guard, avoid runaway
        break;
    }

    // Metamorphic oracle: if the format reports a definite, plausible size and
    // then the block decoder hands back MORE bytes than declared without any
    // error, that is a self-inconsistency no correct implementation exhibits.
    // (Only assert when a declared size was explicitly set and is small enough
    // to be trustworthy, so we never flag inputs the library rejected.)
    if (declared > 0 && declared < (la_int64_t)(1 << 24) &&
        total_read > declared) {
      fprintf(stderr,
              "[oracle:rar5_size_mismatch] declared=%lld read=%lld\n",
              (long long)declared, (long long)total_read);
      std::abort();
    }
  }

  archive_read_free(a);
  return 0;
}