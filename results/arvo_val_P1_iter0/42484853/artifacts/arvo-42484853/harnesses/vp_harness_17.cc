#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

static const int kOptions[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                               3 /*Ahd*/,    4 /*Dcb*/, 11 /*Dht*/,
                               12 /*AhdModified*/};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same size gate and bytes-to-API mapping as the reference harness so the
  // recorded PoC remains a valid seed.
  if (size > 15000000)
    return 0;

  // Use one byte of the input to select which interpolation mode and which
  // sibling output path to exercise. Keep the main payload intact so the PoC
  // reaches open_buffer unchanged.
  const uint8_t selector = (size > 0) ? data[0] : 0;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Exercise the thumbnail path — a sibling parsed-state consumer the
  // reference harness never touches.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    // Access the decoded thumbnail region; if the parser set an inconsistent
    // size vs. allocation this will fault here rather than in dcraw_process.
    const libraw_thumbnail_t &thumb = lib_raw.imgdata.thumbnail;
    if (thumb.thumb && thumb.tlength > 0) {
      volatile unsigned char sink = 0;
      sink ^= thumb.thumb[0];
      sink ^= thumb.thumb[thumb.tlength - 1];
      (void)sink;
    }
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Drive raw2image, a sibling to dcraw_process that also materialises the
  // decoded image from the same parsed metadata.
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    // Metamorphic / consistency oracle: the number of colour planes reported
    // in imgdata.idata.colors must be in [1,4] for any correct decode, and the
    // image dimensions implied by sizes must be self-consistent with the
    // raw buffer the library just produced. No sanitizer checks this relation.
    const libraw_image_sizes_t &sizes = lib_raw.imgdata.sizes;
    const unsigned colors = lib_raw.imgdata.idata.colors;
    if (colors < 1 || colors > 4) {
      fprintf(stderr,
              "[oracle:colors] idata.colors=%u out of valid range [1,4]\n",
              colors);
      std::abort();
    }
    // iwidth/iheight must not exceed the raw frame they were derived from.
    if (sizes.iwidth > sizes.raw_width + sizes.left_margin + 64 ||
        sizes.iheight > sizes.raw_height + sizes.top_margin + 64) {
      fprintf(stderr,
              "[oracle:dims] processed dims (%ux%u) exceed raw frame "
              "(%ux%u margins %u,%u)\n",
              sizes.iwidth, sizes.iheight, sizes.raw_width, sizes.raw_height,
              sizes.left_margin, sizes.top_margin);
      std::abort();
    }
  }

  // Pick one interpolation option, correctly bounded (the original harness
  // over-ran this array; here we index safely so we probe the *processing*
  // paths rather than re-finding the OOB read).
  const int qual = kOptions[selector % (sizeof(kOptions) / sizeof(kOptions[0]))];
  lib_raw.output_params_ptr()->user_qual = qual;

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Metamorphic idempotence: processing the already-processed state again with
  // the same parameters must succeed and yield the same reported dimensions.
  libraw_image_sizes_t before = lib_raw.imgdata.sizes;

  // Produce an in-memory image (a sibling output path to dcraw_ppm_tiff_writer)
  // that consumes the processed buffer; this is a distinct consumer of the
  // same decoded state.
  int mem_err = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_err);
  if (img) {
    // Validate the self-described buffer size against its dimensions. Any
    // correct implementation must satisfy data_size == width*height*colors*
    // (bits/8). A mismatch means the writer would walk off its own buffer.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned long long expected =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expected != 0 && (unsigned)img->data_size < expected) {
        unsigned ds = img->data_size;
        unsigned w = img->width, h = img->height, c = img->colors, b = img->bits;
        lib_raw.dcraw_clear_mem(img);
        fprintf(stderr,
                "[oracle:membuf] data_size=%u < w*h*c*(bits/8) for "
                "%ux%u c=%u bits=%u\n",
                ds, w, h, c, b);
        std::abort();
      }
      // Touch both ends of the declared buffer.
      if (img->data_size > 0) {
        volatile unsigned char sink = 0;
        sink ^= img->data[0];
        sink ^= img->data[img->data_size - 1];
        (void)sink;
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  // Re-run processing to check idempotence of the reported geometry.
  lib_raw.output_params_ptr()->user_qual = qual;
  if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
    libraw_image_sizes_t after = lib_raw.imgdata.sizes;
    if (before.iwidth != after.iwidth || before.iheight != after.iheight) {
      fprintf(stderr,
              "[oracle:idempotence] dcraw_process changed dims on re-run: "
              "%ux%u -> %ux%u\n",
              before.iwidth, before.iheight, after.iwidth, after.iheight);
      std::abort();
    }
  }

  return 0;
}