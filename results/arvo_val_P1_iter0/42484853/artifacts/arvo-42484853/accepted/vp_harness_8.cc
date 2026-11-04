#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// The reference harness's root cause: it loops `sizeof(options)` (== 28) times
// over a 7-element array, reading 4-byte ints off the end -> global-buffer
// -overflow READ of size 4. The root cause is "number of interpolation modes
// driven is larger than the set of valid modes". A sibling is any other way to
// push the parsed RAW state through a code path that assumes a bound the input
// violates. Here we keep the exact bytes->API mapping (open_buffer(data,size))
// but explore different post-unpack call orders and add oracles.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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

  // ---- Oracle 1: dimensions must be self-consistent after a successful unpack.
  // raw_width/raw_height describe the storage buffer; iwidth/iheight the visible
  // image. Any correct implementation keeps the visible image within the raw
  // frame. A violation here means metadata the later pipeline trusts is bogus
  // (the exact kind of out-of-range assumption that underlies the reported bug).
  {
    unsigned rw = lib_raw.imgdata.sizes.raw_width;
    unsigned rh = lib_raw.imgdata.sizes.raw_height;
    unsigned iw = lib_raw.imgdata.sizes.iwidth;
    unsigned ih = lib_raw.imgdata.sizes.iheight;
    if (rw && rh) {
      if (iw > rw + lib_raw.imgdata.sizes.left_margin + 16 ||
          ih > rh + lib_raw.imgdata.sizes.top_margin + 16) {
        fprintf(stderr,
                "[oracle:dims] visible image (%ux%u) exceeds raw frame "
                "(%ux%u)\n",
                iw, ih, rw, rh);
        std::abort();
      }
    }
  }

  // Pick exactly one interpolation mode per fuzz run, driven by the first input
  // byte, over the CORRECT bound of the mode set. This is the sibling path: we
  // do NOT walk off the end of the options array (that was the known bug); we
  // instead let mutation explore each valid mode individually and push deeper
  // into the processing pipeline for each.
  const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                          Dcb,    Dht, AhdModified};
  const size_t num_options = sizeof(options) / sizeof(options[0]);

  size_t sel = (size > 0) ? (data[0] % num_options) : 0;
  lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[sel]);

  // Vary half-size / other decode knobs from input bytes to reach alternate
  // branches in the same pipeline without re-encoding the primary payload.
  if (size > 1) {
    lib_raw.output_params_ptr()->half_size = (data[1] & 1);
    lib_raw.output_params_ptr()->four_color_rgb = (data[1] >> 1) & 1;
    lib_raw.output_params_ptr()->use_camera_wb = (data[1] >> 2) & 1;
    lib_raw.output_params_ptr()->output_bps = ((data[1] >> 3) & 1) ? 16 : 8;
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Explore sibling entry points the reference harness never calls:
  // memory-image generation and the make-thumbnail path both consume the same
  // parsed state and trust the same size metadata.
  int errcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
  if (img) {
    // Oracle 2: the returned buffer's declared size must match its claimed
    // geometry. If data_size disagrees with width*height*colors*(bits/8), a
    // downstream consumer reading `data` will run off the allocation -- exactly
    // the global/heap overflow class of the original report.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned long long expect =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expect != (unsigned long long)img->data_size) {
        fprintf(stderr,
                "[oracle:memimg] declared geometry %ux%u c=%u bits=%u implies "
                "%llu bytes but data_size=%u\n",
                img->width, img->height, img->colors, img->bits, expect,
                img->data_size);
        lib_raw.dcraw_clear_mem(img);
        std::abort();
      }
      // Touch the whole buffer so any oversize claim is caught by ASan too.
      volatile unsigned char acc = 0;
      for (unsigned i = 0; i < img->data_size; i++) {
        acc ^= img->data[i];
      }
      (void)acc;
    }
    lib_raw.dcraw_make_mem_image(&errcode); // re-entrant call on same state
    lib_raw.dcraw_clear_mem(img);
  }

  // Thumbnail path -- another sibling consumer of the parsed metadata.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&errcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  return 0;
}