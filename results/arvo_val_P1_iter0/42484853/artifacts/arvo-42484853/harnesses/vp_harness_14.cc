#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// Sibling-bug harness for LibRaw.
//
// Keep the exact PoC byte->API mapping of the reference harness:
//   lib_raw.open_buffer((char*)data, size)  -- no re-encoding, no length prefix.
//
// Diverge from the reference harness by:
//   * NOT reproducing its own off-by-bytes loop bug
//     (for (i=0; i<sizeof(options); i++)), which was the already-found
//     global-buffer-overflow at LLVMFuzzerTestOneInput.
//   * Driving the same parsed state through additional / sibling entry points
//     that the reference harness never calls: thumbnail unpack, mem image
//     creation, writers, metadata accessors, and re-entrant reuse.
//   * Adding metamorphic / invariant oracles no sanitizer performs.

static const int kQuals[] = {0, 1, 2, 3, 4, 11, 12};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // Use the first byte to pick which interpolation quality / path to drive,
  // so mutations of the PoC explore the space; the rest is still the raw image.
  int sel = 0;
  if (size > 0) sel = data[0] % (int)(sizeof(kQuals) / sizeof(kQuals[0]));

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Oracle 1: image dimensions must be internally consistent after open.
  // raw_width/raw_height are what unpack() will size buffers from; a correct
  // implementation never reports an active area larger than the raw frame.
  {
    unsigned rw = lib_raw.imgdata.sizes.raw_width;
    unsigned rh = lib_raw.imgdata.sizes.raw_height;
    unsigned w  = lib_raw.imgdata.sizes.width;
    unsigned h  = lib_raw.imgdata.sizes.height;
    unsigned lm = lib_raw.imgdata.sizes.left_margin;
    unsigned tm = lib_raw.imgdata.sizes.top_margin;
    if (rw && rh) {
      if ((unsigned long long)w + lm > rw + 1ull ||
          (unsigned long long)h + tm > rh + 1ull) {
        fprintf(stderr,
                "[oracle:dims] active area (%u+%u x %u+%u) exceeds raw frame "
                "(%u x %u)\n",
                w, lm, h, tm, rw, rh);
        std::abort();
      }
    }
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Sibling path A: thumbnail extraction, never touched by the reference
  // harness. Exercises a different decoder family on the same parsed state.
  {
    int tr = lib_raw.unpack_thumb();
    if (tr == LIBRAW_SUCCESS) {
      // dcraw_make_mem_thumb walks the just-decoded thumbnail buffer.
      int errc = 0;
      libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&errc);
      if (thumb) {
        // Oracle 2: a returned bitmap image must have a data_size that matches
        // its advertised geometry; a mismatch means a size field was computed
        // inconsistently with the allocation (classic overflow precursor).
        if (thumb->type == LIBRAW_IMAGE_BITMAP) {
          unsigned long long expect =
              (unsigned long long)thumb->width * thumb->height *
              thumb->colors * (thumb->bits / 8);
          if (expect != 0 && thumb->data_size != 0 &&
              expect != (unsigned long long)thumb->data_size) {
            fprintf(stderr,
                    "[oracle:thumb] data_size %u != w*h*c*(bits/8) %llu\n",
                    thumb->data_size, expect);
            std::abort();
          }
        }
        LibRaw::dcraw_clear_mem(thumb);
      }
    }
  }

  // ---- Main path (anchor): drive dcraw_process like the reference harness,
  // but with a CORRECT loop over the quality options, and only the one chosen
  // by the fuzzed selector, so we don't re-find the reference harness's own
  // array-overrun bug and instead stress the interpolators themselves.
  lib_raw.imgdata.params.user_qual = kQuals[sel];
  // Keep output modest to let the full pipeline run.
  lib_raw.imgdata.params.half_size = (size > 1 && (data[1] & 1)) ? 1 : 0;

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Sibling path B: materialise the processed image into memory and
  // validate its geometry invariants (an entry point the reference harness
  // never reaches).
  {
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)img->width * img->height * img->colors *
            (img->bits / 8);
        // Oracle 3: processed image size must agree with its own dimensions.
        if (expect != 0 && img->data_size != 0 &&
            expect != (unsigned long long)img->data_size) {
          fprintf(stderr,
                  "[oracle:memimg] data_size %u != w*h*c*(bits/8) %llu\n",
                  img->data_size, expect);
          std::abort();
        }
        // Oracle 4: the processed image must not advertise a larger frame than
        // the output sizes reported by the library for the same state.
        unsigned ow = lib_raw.imgdata.sizes.iwidth;
        unsigned oh = lib_raw.imgdata.sizes.iheight;
        if (!lib_raw.imgdata.params.half_size && ow && oh) {
          if (img->width > ow + 1 || img->height > oh + 1) {
            fprintf(stderr,
                    "[oracle:memimg] image %ux%u exceeds reported %ux%u\n",
                    img->width, img->height, ow, oh);
            std::abort();
          }
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  // ---- Sibling path C: re-entrant reuse. Re-running the interpolation with a
  // different quality on the already-processed state exercises paths that
  // assume a fresh buffer; this is a call order the reference harness never
  // performs. Guarded so a library-rejected state is not reported.
  {
    int alt = (sel + 1) % (int)(sizeof(kQuals) / sizeof(kQuals[0]));
    lib_raw.imgdata.params.user_qual = kQuals[alt];
    // dcraw_process() again on the same instance.
    (void)lib_raw.dcraw_process();
  }

  return 0;
}