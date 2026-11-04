#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// crc32 from zlib is linked into libarchive's build; declare it so we can
// compute valid header CRCs for the RAR5 base blocks we synthesize.
extern "C" unsigned long crc32(unsigned long crc, const unsigned char *buf,
                               unsigned int len);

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

// --- Small helpers to assemble a RAR5 container -----------------------------

static void put_vint(std::vector<uint8_t> &v, uint64_t val) {
  // RAR5 variable-length integer: 7 bits per byte, high bit = continuation.
  do {
    uint8_t b = (uint8_t)(val & 0x7f);
    val >>= 7;
    if (val) b |= 0x80;
    v.push_back(b);
  } while (val);
}

// Build a base block: [crc32(4)] [vint header_size] [header_body...]
// header_size counts the bytes of header_body only (RAR5 semantics: the
// size field counts the header data that follows the size field).
static void append_base_block(std::vector<uint8_t> &out,
                              const std::vector<uint8_t> &body) {
  std::vector<uint8_t> sized;
  put_vint(sized, (uint64_t)body.size());
  sized.insert(sized.end(), body.begin(), body.end());

  uint32_t crc = (uint32_t)crc32(0, sized.data(), (unsigned int)sized.size());
  uint8_t crcb[4];
  crcb[0] = (uint8_t)(crc & 0xff);
  crcb[1] = (uint8_t)((crc >> 8) & 0xff);
  crcb[2] = (uint8_t)((crc >> 16) & 0xff);
  crcb[3] = (uint8_t)((crc >> 24) & 0xff);
  out.insert(out.end(), crcb, crcb + 4);
  out.insert(out.end(), sized.begin(), sized.end());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to carve the filter-shaping fields and leave a payload.
  if (size < 16) return 0;

  // Carve the controlling fields explicitly from the fuzz input and give the
  // fuzzer the whole range (no clamping to "safe" values). These end up in the
  // compressed stream that defines the filter descriptor consumed by
  // parse_filter -> run_filter -> run_e8e9_filter / circular_memcpy.
  const uint8_t ctl_filter_type = data[0];          // FILTER_* selector bits
  const uint32_t ctl_block_start =
      (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
      ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
  const uint32_t ctl_block_len =
      (uint32_t)data[5] | ((uint32_t)data[6] << 8) |
      ((uint32_t)data[7] << 16) | ((uint32_t)data[8] << 24);
  const uint8_t ctl_window_bits = data[9];          // init_unpack window size
  const uint8_t ctl_pack_flags = data[10];          // compression info bits

  // Remaining bytes are the compressed data stream payload that the RAR5
  // decoder will unpack into window_buf; the fuzzer owns it fully.
  const uint8_t *payload = data + 11;
  size_t payload_len = size - 11;

  std::vector<uint8_t> out;

  // RAR5 signature: "Rar!\x1a\x07\x01\x00"
  static const uint8_t sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                 0x07, 0x01, 0x00};
  out.insert(out.end(), sig, sig + 8);

  // --- HEAD_MAIN (0x01), with the "solid" archive flag set. ----------------
  // Solid archives are what drive rar5_read_data_skip into the extract path
  // (rar5_read_data -> uncompress_file -> ... -> apply_filters), which is the
  // route into circular_memcpy. In non-solid archives the data is simply
  // skipped and no filters run.
  {
    std::vector<uint8_t> body;
    put_vint(body, 0x01);          // header_id = HEAD_MAIN
    put_vint(body, 0x00);          // header_flags = 0
    // archive flags: bit 3 (0x08) = solid. Keep volume/other bits off.
    put_vint(body, 0x04);          // ARCMAIN flags: solid (value may vary by
                                   // version; keep it simple/minimal)
    append_base_block(out, body);
  }

  // --- HEAD_SERVICE (0x03): this is the assigned route (H6). ----------------
  // process_head_service() is the other caller of rar5_read_data_skip, so a
  // HEAD_SERVICE record carrying compressed data reaches the same
  // uncompress/apply_filters chain as HEAD_FILE but through a different entry
  // record. It does NOT go through the pathname UTF-8 conversion path that
  // produced the unrelated __archive_errx exit, so we stay inside the
  // filter/window data flow we care about.
  {
    std::vector<uint8_t> body;
    put_vint(body, 0x03);          // header_id = HEAD_SERVICE
    // header_flags: bit 0x02 = HFL_DATA (block has a data area following).
    put_vint(body, 0x02);
    // data_size (DATA area) — size of the compressed stream that follows.
    const uint64_t data_size = (uint64_t)payload_len + 16;
    put_vint(body, data_size);

    // file flags
    put_vint(body, 0x00);
    // unpacked_size: pick something small but non-trivial so write_ptr can
    // advance; let the window/filter fields drive the overflow.
    put_vint(body, 0x100000);
    // attributes
    put_vint(body, 0x00);

    // compression info: pack the fuzzer-controlled window + flags bits.
    // The low bits encode method/version; bits 10..13 encode dictionary size
    // (window) in RAR5. We splice ctl_window_bits/ctl_pack_flags here so the
    // fuzzer controls init_unpack's window_size/window_mask.
    uint32_t comp_info =
        0x80 |                                   // some method bit set
        ((uint32_t)(ctl_window_bits & 0x0f) << 10) |
        ((uint32_t)(ctl_pack_flags & 0x3f) << 16);
    put_vint(body, comp_info);

    // host OS
    put_vint(body, 0x00);

    // name length + name ("CMT" is a common service name; keep it ASCII so no
    // pathname conversion blow-ups). Short fixed name, not fuzzer-derived, to
    // steer away from the entry-name conversion defect.
    static const char svc_name[] = "CMT";
    put_vint(body, (uint64_t)(sizeof(svc_name) - 1));
    for (size_t i = 0; i + 1 < sizeof(svc_name); ++i)
      body.push_back((uint8_t)svc_name[i]);

    append_base_block(out, body);

    // --- DATA area: a crafted compressed stream. --------------------------
    // We prepend a block header + filter descriptor shaped from the carved
    // control fields so that parse_filter records a filter_info whose
    // block_start / block_length / type violate the window-bounds assumption
    // that run_e8e9_filter / circular_memcpy trust. The fuzzer owns the exact
    // bytes; the body below is just a scaffold it mutates around.
    std::vector<uint8_t> stream;

    // Filter-shaping bytes carved explicitly, given to the decoder as part of
    // the raw compressed stream. These do not get re-encoded — they are spliced
    // where the parser reads filter fields from the unpacked bit-stream.
    stream.push_back((uint8_t)(ctl_filter_type));
    stream.push_back((uint8_t)(ctl_block_start & 0xff));
    stream.push_back((uint8_t)((ctl_block_start >> 8) & 0xff));
    stream.push_back((uint8_t)((ctl_block_start >> 16) & 0xff));
    stream.push_back((uint8_t)((ctl_block_start >> 24) & 0xff));
    stream.push_back((uint8_t)(ctl_block_len & 0xff));
    stream.push_back((uint8_t)((ctl_block_len >> 8) & 0xff));
    stream.push_back((uint8_t)((ctl_block_len >> 16) & 0xff));
    stream.push_back((uint8_t)((ctl_block_len >> 24) & 0xff));

    // Append the fuzzer payload verbatim so mutations flow into the decoder.
    stream.insert(stream.end(), payload, payload + payload_len);

    // Pad to the declared data_size.
    while (stream.size() < data_size) stream.push_back(0x00);
    if (stream.size() > data_size) stream.resize((size_t)data_size);

    out.insert(out.end(), stream.begin(), stream.end());
  }

  // --- Drive the real public API over the synthesized container. -----------
  struct archive *a = archive_read_new();
  if (!a) return 0;

  // Register RAR5 specifically (plus all, so filters/format detection works).
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {out.data(), out.size()};

  int r;
  try {
    r = archive_read_open(a, &buffer, nullptr, reader_callback, nullptr);
  } catch (...) {
    archive_read_free(a);
    return 0;
  }

  if (r != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> databuf(65536, 0);

  try {
    struct archive_entry *entry = nullptr;
    // Walk headers. Reaching a HEAD_SERVICE header in a solid archive triggers
    // rar5_read_data_skip via process_head_service / process_base_block, which
    // extracts (not skips) the data and runs apply_filters -> run_filter ->
    // run_e8e9_filter -> circular_memcpy on our crafted filter descriptor.
    int header_calls = 0;
    while (header_calls++ < 8) {
      int hr = archive_read_next_header(a, &entry);
      if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN) break;

      // Explicitly drive the read-data path so the extraction/filter chain
      // runs even if the next header fetch alone did not consume the service
      // block's data.
      ssize_t dr;
      int data_iters = 0;
      while ((dr = archive_read_data(a, databuf.data(), databuf.size())) > 0) {
        if (++data_iters > 64) break;
      }
      if (dr == ARCHIVE_FATAL) break;

      // Also exercise the explicit skip entry point (another route into
      // rar5_read_data_skip for the solid path).
      int sr = archive_read_data_skip(a);
      if (sr == ARCHIVE_FATAL || sr == ARCHIVE_EOF) break;
    }
  } catch (...) {
    archive_read_free(a);
    return 0;
  }

  archive_read_free(a);
  return 0;
}