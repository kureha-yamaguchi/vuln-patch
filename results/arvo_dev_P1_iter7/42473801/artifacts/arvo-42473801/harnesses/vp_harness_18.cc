#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// ---- in-memory stream driven through the low-level callback API ----
struct Stream {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

static ssize_t stream_read(struct archive *a, void *cd, const void **block) {
  (void)a;
  Stream *s = reinterpret_cast<Stream *>(cd);
  if (s->pos >= s->len) {
    *block = nullptr;
    return 0;
  }
  // Hand out the whole remainder in one shot.
  *block = s->buf + s->pos;
  ssize_t n = (ssize_t)(s->len - s->pos);
  s->pos = s->len;
  return n;
}

static int64_t stream_skip(struct archive *a, void *cd, int64_t request) {
  (void)a;
  Stream *s = reinterpret_cast<Stream *>(cd);
  int64_t avail = (int64_t)(s->len - s->pos);
  if (request > avail) request = avail;
  if (request < 0) request = 0;
  s->pos += (size_t)request;
  return request;
}

static int stream_open(struct archive *a, void *cd) {
  (void)a;
  Stream *s = reinterpret_cast<Stream *>(cd);
  s->pos = 0;
  return ARCHIVE_OK;
}

static int stream_close(struct archive *a, void *cd) {
  (void)a; (void)cd;
  return ARCHIVE_OK;
}

// ---- RAR5 var-int encoder (7 bits per byte, continuation in MSB) ----
static void put_vint(std::vector<uint8_t> &v, uint64_t x) {
  for (;;) {
    uint8_t b = (uint8_t)(x & 0x7f);
    x >>= 7;
    if (x) {
      v.push_back(b | 0x80);
    } else {
      v.push_back(b);
      break;
    }
  }
}

// crc32 (same polynomial libarchive uses for RAR5 header CRC)
static uint32_t crc32_calc(const uint8_t *p, size_t n) {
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

// Append a RAR5 base block: CRC32(hdr) + hdr_size(vint) + hdr bytes.
// hdr begins at the header_id field (what the CRC covers together with
// the hdr_size vint, per process_base_block).
static void append_block(std::vector<uint8_t> &out,
                         const std::vector<uint8_t> &hdr_body) {
  // hdr_body = [header_id vint][header_flags vint][...]
  std::vector<uint8_t> sized;
  put_vint(sized, hdr_body.size());     // hdr_size var-int (hdr_size_len prefix)
  // The CRC in RAR5 covers hdr_size_len + body (the region read_ahead'd as
  // hdr_size = raw_hdr_size + hdr_size_len). crc computed over 'p' of
  // length hdr_size starting at the hdr_size var-int.
  std::vector<uint8_t> crc_region;
  crc_region.insert(crc_region.end(), sized.begin(), sized.end());
  crc_region.insert(crc_region.end(), hdr_body.begin(), hdr_body.end());
  uint32_t crc = crc32_calc(crc_region.data(), crc_region.size());

  // emit: u32 crc (LE) + crc_region
  out.push_back((uint8_t)(crc & 0xff));
  out.push_back((uint8_t)((crc >> 8) & 0xff));
  out.push_back((uint8_t)((crc >> 16) & 0xff));
  out.push_back((uint8_t)((crc >> 24) & 0xff));
  out.insert(out.end(), crc_region.begin(), crc_region.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a few controlling fields explicitly from the fuzz bytes, then
  // hand the fuzzer full control of the rest (the compressed/filter payload).
  if (size < 8) return 0;

  const uint64_t filter_block_start  = (uint64_t)data[0] |
                                       ((uint64_t)data[1] << 8);
  const uint64_t filter_block_length = (uint64_t)data[2] |
                                       ((uint64_t)data[3] << 8) |
                                       ((uint64_t)data[4] << 16) |
                                       ((uint64_t)data[5] << 24);
  const uint8_t filter_type = data[6] & 0x07; // DELTA/E8/E8E9/ARM selectors
  const uint8_t main_flags_sel = data[7];

  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;

  std::vector<uint8_t> arc;

  // RAR5 signature: "Rar!\x1A\x07\x01\x00"
  static const uint8_t sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};
  arc.insert(arc.end(), sig, sig + 8);

  // ---- HEAD_MAIN (0x01) ----
  {
    std::vector<uint8_t> body;
    put_vint(body, 0x01);                 // header_id = HEAD_MAIN
    put_vint(body, 0x00);                 // header_flags
    // archive flags var-int; bit 0 = volume, use fuzz-selected bits but
    // set solid (bit used by process_head_main -> rar->main.solid).
    // RAR5 main archive flags: 0x0001 volume, 0x0002 volume number present,
    // 0x0004 solid, ... Set solid to drive the skip-mode extraction route.
    uint64_t aflags = 0x0004 | (main_flags_sel & 0x01); // solid [+ maybe volume]
    put_vint(body, aflags);
    if (aflags & 0x0002) put_vint(body, 0); // vol number if flagged (not here)
    append_block(arc, body);
  }

  // ---- HEAD_FILE (0x02) with a filter descriptor baked into payload ----
  {
    std::vector<uint8_t> body;
    put_vint(body, 0x02);                 // header_id = HEAD_FILE
    put_vint(body, 0x00);                 // header_flags
    put_vint(body, 0x00);                 // file flags
    put_vint(body, filter_block_length ? filter_block_length : 1); // unpacked sz
    put_vint(body, 0x00);                 // attributes
    put_vint(body, 0x00);                 // compression info (method 0 area)
    put_vint(body, 0x00);                 // host os
    put_vint(body, 1);                    // name length
    body.push_back('f');                  // name
    // Splice the attacker-controlled filter fields + fuzzer payload after
    // the header so the compressed stream / filter block_length var-int is
    // fully fuzzer-owned.
    put_vint(body, filter_type);
    put_vint(body, filter_block_start);
    put_vint(body, filter_block_length);
    body.insert(body.end(), payload, payload + payload_len);
    append_block(arc, body);
  }

  // Also append the raw fuzzer payload after the structured container so
  // mutations can push arbitrary compressed data into the stream region the
  // rar5 reader consumes during extraction.
  arc.insert(arc.end(), payload, payload + payload_len);

  // ---- drive through the low-level callback API + data_skip route ----
  struct archive *a = archive_read_new();
  if (!a) return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Stream s = { arc.data(), arc.size(), 0 };
  archive_read_set_callback_data(a, &s);
  archive_read_set_open_callback(a, stream_open);
  archive_read_set_read_callback(a, stream_read);
  archive_read_set_skip_callback(a, stream_skip);
  archive_read_set_close_callback(a, stream_close);

  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int hdr_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK && hdr_count < 8) {
    hdr_count++;

    int64_t declared = -1;
    if (archive_entry_size_is_set(entry))
      declared = archive_entry_size(entry);

    // Primary data-consuming route: archive_read_data_skip -> rar5_read_data_skip
    // (solid archive => extract-and-dispose path into apply_filters/run_filter).
    int sret = archive_read_data_skip(a);
    if (sret == ARCHIVE_FATAL)
      break;

    // Oracle: if size was declared, the unpacker must not have been able to
    // produce more data than declared. We can't peek write_ptr from here, but
    // a follow-up read on a fully-skipped entry must yield no new bytes beyond
    // the declared size. Read into a buffer and tally.
    if (declared >= 0) {
      std::vector<uint8_t> tmp(4096);
      int64_t total = 0;
      ssize_t r;
      while ((r = archive_read_data(a, tmp.data(), tmp.size())) > 0) {
        total += r;
        if (total > declared) {
          fprintf(stderr,
                  "[oracle:rar5-overrun] extracted %lld bytes exceeds "
                  "declared size %lld\n",
                  (long long)total, (long long)declared);
          std::abort();
        }
        if (total > (int64_t)(1 << 26)) break; // runaway guard
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}