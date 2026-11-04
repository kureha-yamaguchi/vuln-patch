#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Variant-analysis harness for the known global-buffer-overflow reached via
// LLVMFuzzerTestOneInput in the LibRaw OSS-Fuzz target. The reference harness
// drives dcraw_process() with a sweep of interpolation (user_qual) options and
// iterates "sizeof(options)" (== 28) over an array of only 7 ints — an obvious
// out-of-bounds read of the options[] global itself, independent of any single
// interpolation path. We keep the exact bytes->API mapping (open_buffer on the
// raw (data,size) buffer) so the recorded PoC stays a valid seed, but first
// drive several *other* public entry points on the parsed object to reach code
// the generic reference harness never exercises, then anchor on the dcraw path.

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
  // Same size gate as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ---- EXACT bytes-to-API mapping from the reference harness (anchor seed) ----
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR: drive public API the reference target skips ----
  // These run before the known crash site, so on the vulnerable build they add
  // fresh function coverage; on the fixed build they become part of normal
  // exploration.

  // Query metadata / sizes without unpacking first — exercises accessors.
  {
    libraw_image_sizes_t *sz = &lib_raw.imgdata.sizes;
    (void)sz->raw_width;
    (void)sz->raw_height;
    (void)sz->width;
    (void)sz->height;

    // Thumbnail path is a completely separate decoder family.
    int tr = lib_raw.unpack_thumb();
    if (tr == LIBRAW_SUCCESS) {
      // dcraw_thumb_writer requires a path; instead just touch the memory image
      // creation path which runs the thumbnail post-processing.
      int terr = 0;
      libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
      if (thumb) {
        LibRaw::dcraw_clear_mem(thumb);
      }
    }
  }

  // Now unpack the main image.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exercise the raw-to-image path and a mem-image dump before the dcraw sweep.
  {
    int rerr = lib_raw.raw2image();
    if (rerr == LIBRAW_SUCCESS) {
      // Touch the allocated image buffer bounds.
      libraw_image_sizes_t *sz = &lib_raw.imgdata.sizes;
      unsigned iw = sz->iwidth;
      unsigned ih = sz->iheight;
      if (lib_raw.imgdata.image && iw && ih) {
        // Read first and last pixel — guarded by the reported sizes. A size
        // field that over-reports relative to the real allocation is a sibling
        // of the same "trusted-size vs real-buffer" root cause.
        volatile unsigned short v0 = lib_raw.imgdata.image[0][0];
        (void)v0;
      }
      lib_raw.free_image();
    }
  }

  // ---- ANCHOR: reproduce the known crash path (dcraw_process option sweep) ----
  // Faithful to the reference harness, including its buggy loop bound: the
  // iteration count is sizeof(options) (bytes), not the element count, so the
  // loop walks past the end of the options[] global — that OOB READ of size 4
  // is the reported root cause. We keep it verbatim so the fix's completeness
  // is what gets tested.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    // Metamorphic / oracle: dcraw_process() must leave the post-processed
    // image dimensions consistent with the declared sizes. Any correct
    // implementation yields width*height>0 when it reports success, and the
    // mem-image it produces must match those dimensions. A mismatch means the
    // size record and the real buffer disagree — the same class of fault as
    // the reported overflow, but observable without a sanitizer trip.
    int merr = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
    if (img) {
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        libraw_image_sizes_t *sz = &lib_raw.imgdata.sizes;
        unsigned long long declared =
            (unsigned long long)img->width * (unsigned long long)img->height *
            (unsigned long long)img->colors *
            ((unsigned long long)img->bits / 8ULL);
        if (declared != (unsigned long long)img->data_size) {
          fprintf(stderr,
                  "[oracle:memimage_size] data_size=%u but "
                  "w*h*c*(bits/8)=%llu (w=%u h=%u c=%u bits=%u)\n",
                  img->data_size, declared, img->width, img->height,
                  img->colors, img->bits);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
        // The processed image must not claim to be larger than the raw canvas
        // it was derived from (a sibling of the trusted-size overflow).
        if (sz->iwidth && sz->iheight &&
            (img->width > sz->iwidth + 2 || img->height > sz->iheight + 2)) {
          fprintf(stderr,
                  "[oracle:dim_grow] processed %ux%u exceeds iwidth/iheight "
                  "%ux%u\n",
                  img->width, img->height, sz->iwidth, sz->iheight);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}