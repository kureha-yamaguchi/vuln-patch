#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static const InterpolationOptions kOptions[] = {Linear, Vng, Ppg, Ahd,
                                                Dcb,    Dht, AhdModified};
static const size_t kNumOptions = sizeof(kOptions) / sizeof(kOptions[0]);

// Exercise the post-open/unpack entry points that the reference harness never
// touches: thumbnail extraction, raw2image, in-memory image rendering.
static void drive_extra(LibRaw &lr) {
  int err = 0;
  if (lr.unpack_thumb() == LIBRAW_SUCCESS) {
    libraw_processed_image_t *th = lr.dcraw_make_mem_thumb(&err);
    if (th) LibRaw::dcraw_clear_mem(th);
  }
  lr.raw2image();
  lr.free_image();
}

static void render_once(LibRaw &lr, int qual) {
  lr.output_params_ptr()->user_qual = qual;
  if (lr.dcraw_process() != LIBRAW_SUCCESS) return;
  int err = 0;
  libraw_processed_image_t *img = lr.dcraw_make_mem_image(&err);
  if (img) LibRaw::dcraw_clear_mem(img);
}

// Build a BigTIFF (II, magic 43, offset size 8) container around fuzz bytes.
// The 64-bit first-IFD offset and everything after the header (entry count,
// per-entry tag/type/64-bit count/64-bit value, next-IFD) come from the fuzzer.
static void probe_bigtiff(const uint8_t *data, size_t size) {
  if (size < 9) return;
  std::vector<uint8_t> buf;
  buf.reserve(size + 16);
  // Header: "II", 43, offset-size 8, reserved 0
  const uint8_t hdr[8] = {0x49, 0x49, 0x2B, 0x00, 0x08, 0x00, 0x00, 0x00};
  buf.insert(buf.end(), hdr, hdr + 8);
  // 64-bit IFD offset: either canonical 16 or fully fuzz-controlled.
  if (data[0] & 1) {
    buf.insert(buf.end(), data + 1, data + 9);
  } else {
    const uint8_t off[8] = {16, 0, 0, 0, 0, 0, 0, 0};
    buf.insert(buf.end(), off, off + 8);
  }
  // IFD body: 8-byte count + 20-byte entries, all from fuzz bytes.
  buf.insert(buf.end(), data + 9, data + size);

  LibRaw lr;
  if (lr.open_buffer(reinterpret_cast<char *>(buf.data()), buf.size()) !=
      LIBRAW_SUCCESS)
    return;
  lr.adjust_sizes_info_only();
  if (lr.unpack() != LIBRAW_SUCCESS) return;
  drive_extra(lr);
  render_once(lr, kOptions[data[0] % kNumOptions]);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;

  // New route first: the same bytes wrapped in a BigTIFF container.
  if (size < 2000000) probe_bigtiff(data, size);

  // Anchor: identical bytes-to-API mapping as the reference harness.
  LibRaw lib_raw;
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) return 0;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) return 0;

  drive_extra(lib_raw);

  for (size_t i = 0; i < kNumOptions; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(kOptions[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) return 0;
    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) LibRaw::dcraw_clear_mem(img);
  }

  return 0;
}