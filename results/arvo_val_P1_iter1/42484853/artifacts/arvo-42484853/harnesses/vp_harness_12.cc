/*  Sibling-bug harness for LibRaw OSS-Fuzz — derived from libraw_fuzzer.cc.

    Root cause under analysis: the generic fuzz target drives dcraw_process()
    across all demosaic (user_qual) modes on arbitrary attacker-controlled RAW
    buffers. The reported fault (global-buffer-overflow in convert_to_rgb())
    comes from post-processing stages reading past arrays sized from parsed
    metadata that the input does not actually honor. The reference harness
    reached it through unpack() + dcraw_process().

    This harness keeps the EXACT bytes-to-API mapping (open_buffer(data,size))
    so the recorded PoC remains a valid seed, but EXPLORES other public entry
    points BEFORE the anchored crash site: metadata queries, thumbnail
    extraction, the mem-image writer, and a metamorphic idempotence check on
    the memory-image dimensions. The goal is a DIFFERENT innermost frame or an
    oracle violation on the same under-fuzzed path.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Demosaic / interpolation modes (same semantics as reference harness, but
// note: the original iterated `i < sizeof(options)` — a latent bug that indexed
// far past the array. We iterate correctly here so we actually cover the
// *distinct* modes rather than reading garbage mode values.)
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
  // Input less than 15mb — keep reference guard so the PoC stays a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR MAPPING: identical byte->API handoff as the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive public query/accessor entry points that the reference harness never
  // touches. These read parsed-metadata-derived state and are in the same call
  // graph that sizes the buffers convert_to_rgb() / post-processing walk.

  // Metadata accessors: these just read fields, but exercise COLOR/IMGDATA
  // population paths that the demosaic code later trusts.
  const libraw_data_t &im = lib_raw.imgdata;
  volatile unsigned mq_raw_w = im.sizes.raw_width;
  volatile unsigned mq_raw_h = im.sizes.raw_height;
  volatile unsigned mq_w = im.sizes.width;
  volatile unsigned mq_h = im.sizes.height;
  volatile unsigned mq_colors = im.idata.colors;
  volatile unsigned mq_filters = im.idata.filters;
  (void)mq_raw_w; (void)mq_raw_h; (void)mq_colors; (void)mq_filters;

  // ORACLE: a correct parser must never advertise a visible image larger than
  // the raw sensor frame it claims to have decoded. Sanitizers do not check
  // this relation; a fix that merely clamps convert_to_rgb() without fixing the
  // metadata would still violate it, and that mismatch is exactly what lets the
  // post-processing arrays be mis-sized.
  if (mq_w != 0 && mq_h != 0 && mq_raw_w != 0 && mq_raw_h != 0) {
    if (mq_w > mq_raw_w + 64 || mq_h > mq_raw_h + 64) {
      fprintf(stderr,
              "[oracle:dims] visible %ux%u exceeds raw %ux%u\n",
              (unsigned)mq_w, (unsigned)mq_h,
              (unsigned)mq_raw_w, (unsigned)mq_raw_h);
      std::abort();
    }
  }

  // Thumbnail path: separate parser/entry family from the main demosaic path.
  // unpack_thumb() reaches thumbnail-specific decode code not on the
  // dcraw_process() route — a sibling entry into the same under-fuzzed object.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
    if (thumb) {
      // Touch the returned buffer so any mis-sized thumbnail read/write faults.
      if (thumb->data_size > 0) {
        volatile unsigned char probe = thumb->data[0];
        volatile unsigned char probe2 = thumb->data[thumb->data_size - 1];
        (void)probe; (void)probe2;
      }
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // ---- ANCHOR: the known-crash path ------------------------------------
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};
  const int n_options = (int)(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < n_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Divergence from the reference harness: actually materialize the processed
    // image and walk its declared buffer. This drives dcraw_make_mem_image()
    // and forces reads across the full post-processing output, widening the
    // chance of hitting a sibling overflow at a different frame than
    // convert_to_rgb().
    int merr = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
    if (img) {
      // ORACLE: the reported data_size must match the geometric expectation
      // for a bitmap image. If post-processing produced inconsistent metadata
      // (the symptom of the size-assumption bug), these disagree without any
      // sanitizer firing.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)img->width * img->height * img->colors *
            (img->bits / 8);
        if (expect != 0 && (unsigned long long)img->data_size != expect) {
          fprintf(stderr,
                  "[oracle:memsize] data_size=%u but w*h*c*(bits/8)=%llu\n",
                  (unsigned)img->data_size, expect);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      if (img->data_size > 0) {
        volatile unsigned char p0 = img->data[0];
        volatile unsigned char pn = img->data[img->data_size - 1];
        (void)p0; (void)pn;
      }
      LibRaw::dcraw_clear_mem(img);
    }

    // recycle processing state between modes so each pass re-derives buffers
    // from the parsed (attacker-controlled) metadata — exercising re-entrant
    // use of the same object.
    lib_raw.free_image();
  }

  return 0;
}