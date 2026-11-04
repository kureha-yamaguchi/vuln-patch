/*  Big-endian IFD parse path harness (H5) for LibRaw TIFF decode.
    Anchors on the recorded little-endian PoC by feeding (data,size)
    straight to open_buffer (same mapping as the reference harness),
    then explores sibling routes: a big-endian 'MM' container built
    from the same fuzz bytes, driven through a different call order
    and additional public entry points (raw2image, adjust_sizes_info_only,
    dcraw_make_mem_image / dcraw_clear_mem).
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdlib>
#include <cstring>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Drive one buffer through the decode pipeline. Returns after any stage fails.
static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Sibling entry point: size inspection without full unpack.
  lib_raw.adjust_sizes_info_only();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Sibling entry point: raw2image reads strip/sample arrays directly.
  lib_raw.raw2image();

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }

    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }
}

// Build a big-endian ('MM' 0x00 0x2A) classic TIFF whose IFD count/offset
// fields are carved from the fuzz bytes (byte-swapped, so the fuzzer owns
// the controlling count fields in the MM parse branch).
static std::string build_be_tiff(const uint8_t *data, size_t size) {
  std::string out;
  // Header: 'MM' big-endian, magic 42, IFD offset = 8.
  const unsigned char hdr[8] = {'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};
  out.append(reinterpret_cast<const char *>(hdr), 8);

  // Number of directory entries: carve from fuzz bytes (big-endian u16).
  uint16_t nentries = 0;
  if (size >= 2) {
    nentries = (uint16_t)((data[0] << 8) | data[1]);
  }
  // Cap entries so we stay roughly within the payload we will append,
  // but do NOT clamp the per-entry count/offset fields.
  uint16_t max_entries = 1;
  size_t avail_after = (size > 2) ? (size - 2) : 0;
  if (avail_after / 12 > 0) {
    max_entries = (uint16_t)(avail_after / 12);
    if (max_entries == 0) max_entries = 1;
  }
  if (nentries == 0 || nentries > max_entries) {
    nentries = max_entries;
  }

  unsigned char ne[2] = {(unsigned char)(nentries >> 8),
                         (unsigned char)(nentries & 0xFF)};
  out.append(reinterpret_cast<const char *>(ne), 2);

  // Append IFD entries straight from the fuzz payload (big-endian in situ).
  // Each entry is 12 bytes: tag(2) type(2) count(4) value/offset(4).
  const uint8_t *payload = (size > 2) ? data + 2 : data;
  size_t payload_len = (size > 2) ? size - 2 : 0;
  size_t need = (size_t)nentries * 12;
  for (size_t i = 0; i < need; i++) {
    if (i < payload_len) {
      out.push_back((char)payload[i]);
    } else {
      out.push_back((char)0);
    }
  }

  // Next IFD offset = 0.
  const unsigned char zero4[4] = {0, 0, 0, 0};
  out.append(reinterpret_cast<const char *>(zero4), 4);

  // Trailing data region so out-of-struct value/offset fields can point
  // somewhere within the buffer; fill from remaining fuzz bytes.
  if (payload_len > need) {
    out.append(reinterpret_cast<const char *>(payload + need),
               payload_len - need);
  }
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw fuzz bytes to the decode API EXACTLY as the reference
  // harness does. The recorded little-endian PoC must hit the known site
  // here, unmodified.
  run_pipeline(reinterpret_cast<const char *>(data), size);

  // ---- EXPLORE: big-endian ('MM') IFD parse path (H5) ----
  // Build an MM container from the same fuzz bytes, driving the equivalent
  // unchecked count/offset reads through the byte-swapping branch.
  std::string be = build_be_tiff(data, size);
  if (!be.empty()) {
    run_pipeline(be.data(), be.size());
  }

  return 0;
}