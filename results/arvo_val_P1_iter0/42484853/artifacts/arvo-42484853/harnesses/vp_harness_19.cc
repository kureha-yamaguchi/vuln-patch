#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Interpolation / output-quality modes exercised individually.
static const int kQualities[] = {0, 1, 2, 3, 4, 11, 12};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size gate and bytes->API mapping intact so
  // the recorded PoC remains a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Oracle: metadata geometry invariants after unpack ----
  // Any correct decoder must keep the cropped/processed image within the raw
  // sensor dimensions. Violations here indicate memory the downstream
  // processing stages will index out of bounds for.
  {
    const unsigned raw_w = lib_raw.imgdata.sizes.raw_width;
    const unsigned raw_h = lib_raw.imgdata.sizes.raw_height;
    const unsigned w = lib_raw.imgdata.sizes.width;
    const unsigned h = lib_raw.imgdata.sizes.height;
    const unsigned lm = lib_raw.imgdata.sizes.left_margin;
    const unsigned tm = lib_raw.imgdata.sizes.top_margin;

    if (raw_w != 0 && raw_h != 0) {
      // width/height plus their margins must fit inside the raw frame.
      if ((unsigned long long)w + lm > (unsigned long long)raw_w ||
          (unsigned long long)h + tm > (unsigned long long)raw_h) {
        fprintf(stderr,
                "[oracle:geometry] processed area (%u+%u x %u+%u) exceeds raw "
                "frame (%u x %u)\n",
                w, lm, h, tm, raw_w, raw_h);
        std::abort();
      }
    }
  }

  // Derive a small selector from the input so mutations explore different
  // orderings/modes without re-encoding the main payload.
  unsigned char sel = (size > 0) ? data[0] : 0;

  // ---- Explore sibling entry points the reference harness never calls ----

  // 1) Thumbnail path: a distinct decode route sharing the same parsed state.
  if (sel & 0x01) {
    if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
      lib_raw.dcraw_thumb_writer("/dev/null");
    }
  }

  // 2) Raw2image: populates the image array directly, a different consumer of
  // the same size metadata than dcraw_process's internal allocation.
  if (sel & 0x02) {
    lib_raw.raw2image();
    lib_raw.free_image();
  }

  // 3) Drive a SINGLE interpolation quality per run (correct element count),
  // picked by the fuzzer, so each mode is reachable deeply rather than
  // over-reading a mode table. This probes dcraw_process for every quality
  // along a hardened loop.
  {
    int qidx = (size > 1 ? data[1] : 0) %
               (int)(sizeof(kQualities) / sizeof(kQualities[0]));
    lib_raw.output_params_ptr()->user_qual = kQualities[qidx];
    // Optionally toggle half-size / four-color to reach other branches.
    lib_raw.output_params_ptr()->half_size = (sel & 0x04) ? 1 : 0;
    lib_raw.output_params_ptr()->four_color_rgb = (sel & 0x08) ? 1 : 0;

    int pr = lib_raw.dcraw_process();
    if (pr == LIBRAW_SUCCESS) {
      // 4) Post-process consumers: memory image + writers exercise the
      // allocated output buffer sized from the same geometry fields.
      int errcode = 0;
      libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
      if (img) {
        // Oracle: declared data_size must match the geometry/channel product.
        unsigned long long expect =
            (unsigned long long)img->width * img->height * img->colors *
            (img->bits / 8);
        if (img->type == LIBRAW_IMAGE_BITMAP && expect != 0 &&
            img->data_size != expect) {
          fprintf(stderr,
                  "[oracle:membuf] data_size=%u but w*h*c*bytes=%llu\n",
                  img->data_size, expect);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
        LibRaw::dcraw_clear_mem(img);
      }

      libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&errcode);
      if (thumb) {
        LibRaw::dcraw_clear_mem(thumb);
      }
    }
  }

  lib_raw.recycle();
  return 0;
}