#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// Sibling-bug harness for the LibRaw OSS-Fuzz target.
//
// The reference harness drives the parsed raw through dcraw_process() with
// a handful of interpolation qualities. The known crash in this set is a
// global-buffer-overflow inside convert_to_rgb() (and friends) reached that
// way. To add new evidence we:
//
//   1) EXPLORE FIRST: before touching the dcraw postprocess pipeline (the
//      anchored crash path), drive OTHER public entry points that consume the
//      same freshly-parsed metadata — the thumbnail extractor, the metadata
//      accessors, raw2image, the mem-image writers — so we reach code the
//      reference harness never runs, with the exact PoC shape.
//
//   2) ADD AN ORACLE no sanitizer performs: cross-check the dimensions that
//      LibRaw reports through its public image sizes struct against the actual
//      allocation it makes for the processed image. A correct implementation
//      must never report an image whose byte footprint exceeds what it claimed
//      to allocate; convert_to_rgb() and the colour pipeline index memory sized
//      from exactly these fields, so a mismatch is the upstream of the known
//      overflow.
//
// The bytes-to-API mapping is identical to the reference harness: (data, size)
// is passed verbatim to open_buffer(). No re-encoding, no length prefix.

static void try_metadata_queries(LibRaw &lib_raw) {
  // These are read-only public accessors over the parsed state. They never
  // appear in the reference harness, so reaching them with the PoC shape is
  // new coverage into the metadata-handling region.
  libraw_image_sizes_t &sizes = lib_raw.imgdata.sizes;
  volatile unsigned sink = 0;
  sink += sizes.raw_width;
  sink += sizes.raw_height;
  sink += sizes.width;
  sink += sizes.height;
  sink += sizes.top_margin;
  sink += sizes.left_margin;
  sink += sizes.iwidth;
  sink += sizes.iheight;

  // Color/metadata structs the sibling entry points consult.
  volatile int csink = 0;
  csink += lib_raw.imgdata.idata.colors;
  csink += (int)lib_raw.imgdata.idata.filters;
  (void)sink;
  (void)csink;

  // Public helper queries.
  (void)lib_raw.COLOR(0, 0);
  (void)lib_raw.COLOR(1, 1);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same size gate as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ---- ANCHOR MAPPING: identical to the reference harness. ----
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // -------- EXPLORE BEFORE ANCHORING --------
  // 1) Metadata queries on the parsed header (new, cheap, read-only).
  try_metadata_queries(lib_raw);

  // 2) Thumbnail path: a completely separate decoder family from dcraw_process.
  //    unpack_thumb() parses embedded thumbnails; dcraw_make_mem_thumb()
  //    allocates and emits them. This exercises a sibling parse/alloc path
  //    sized from the same header fields that the known overflow abuses.
  int thumb_rc = lib_raw.unpack_thumb();
  if (thumb_rc == LIBRAW_SUCCESS) {
    int tmem_rc = 0;
    libraw_processed_image_t *timg = lib_raw.dcraw_make_mem_thumb(&tmem_rc);
    if (timg) {
      // Oracle A: the reported thumbnail byte length must match its
      // dimensions*components*bits footprint for bitmap thumbs. A mismatch
      // means the public size fields and the actual buffer disagree — the
      // exact precondition that lets downstream indexing run off the end.
      if (timg->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)timg->width * timg->height *
            timg->colors * (timg->bits / 8);
        if (expect != 0 && (unsigned long long)timg->data_size < expect) {
          fprintf(stderr,
                  "[oracle:thumb_size_underalloc] reported data_size=%u < "
                  "w*h*c*bytes=%llu\n",
                  timg->data_size, expect);
          lib_raw.dcraw_clear_mem(timg);
          std::abort();
        }
      }
      lib_raw.dcraw_clear_mem(timg);
    }
  }

  // Now the main decode of the sensor data.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // 3) raw2image(): populates imgdata.image directly from raw samples. This is
  //    a separate entry into the colour-plane handling than dcraw_process,
  //    reached before any postprocessing — new path over the same buffers.
  int r2i = lib_raw.raw2image();
  if (r2i == LIBRAW_SUCCESS) {
    // Oracle B: iwidth/iheight must be consistent with the allocated image.
    // If the library grew imgdata.image but the public iwidth*iheight claims
    // more pixels than were allocated, callers (and convert_to_rgb) index
    // past the end. We can't read the allocation size directly, but we can
    // assert the non-degenerate invariant that reported active area fits
    // within the raw frame it was carved from.
    libraw_image_sizes_t &s = lib_raw.imgdata.sizes;
    if (s.raw_width != 0 && s.raw_height != 0) {
      if ((unsigned)(s.left_margin) + (unsigned)s.width > (unsigned)s.raw_width +
              64u /* some formats legitimately pad; tolerate small slack */) {
        fprintf(stderr,
                "[oracle:active_area_exceeds_raw_x] left=%u width=%u raw_w=%u\n",
                s.left_margin, s.width, s.raw_width);
        std::abort();
      }
      if ((unsigned)(s.top_margin) + (unsigned)s.height >
          (unsigned)s.raw_height + 64u) {
        fprintf(stderr,
                "[oracle:active_area_exceeds_raw_y] top=%u height=%u raw_h=%u\n",
                s.top_margin, s.height, s.raw_height);
        std::abort();
      }
    }
    lib_raw.free_image();
  }

  // -------- ANCHOR: the dcraw postprocess pipeline --------
  // Choose the interpolation quality from the input itself so mutations of the
  // PoC explore different code paths inside the colour pipeline (the reference
  // harness's loop was buggy — sizeof(options) iterated far past the array).
  static const int qualities[] = {0, 1, 2, 3, 4, 11, 12};
  int sel = size ? (data[0] % (int)(sizeof(qualities) / sizeof(qualities[0])))
                 : 0;
  lib_raw.imgdata.params.user_qual = qualities[sel];

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // 4) After processing, emit the memory image and cross-check sizes. This is
  //    a different exit than the reference harness, and the oracle below fires
  //    on the same class of size/alloc disagreement that underlies the known
  //    convert_to_rgb overflow — but reports it even when ASan stays quiet.
  int mem_rc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_rc);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned long long expect =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expect != 0 && (unsigned long long)img->data_size < expect) {
        fprintf(stderr,
                "[oracle:image_size_underalloc] data_size=%u < "
                "w*h*c*bytes=%llu (w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expect, img->width, img->height, img->colors,
                img->bits);
        lib_raw.dcraw_clear_mem(img);
        std::abort();
      }
      // Oracle C: processed dimensions must agree with the public sizes struct.
      libraw_image_sizes_t &s = lib_raw.imgdata.sizes;
      if (s.width != 0 && s.height != 0 &&
          (img->width != s.width || img->height != s.height)) {
        fprintf(stderr,
                "[oracle:dim_mismatch] mem_image %ux%u != sizes %ux%u\n",
                img->width, img->height, s.width, s.height);
        lib_raw.dcraw_clear_mem(img);
        std::abort();
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}