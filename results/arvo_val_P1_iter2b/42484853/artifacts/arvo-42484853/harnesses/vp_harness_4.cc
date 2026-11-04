#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Sibling-route harness for the LibRaw postprocessing region.
// The reference harness drives dcraw_process() in a generic loop; here we
// take a different route: inspect sizes, run raw2image() explicitly, query
// the decoder info, then reach the anchored dcraw_process() after driving
// the same parsed state through sibling entry points. A metamorphic oracle
// cross-checks the dimensions reported by adjust_sizes_info_only() against
// the image dimensions after processing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;
  if (size < 16)
    return 0;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Route 1: query sizes before unpack. adjust_sizes_info_only parses the
  // metadata-derived geometry without decoding pixels.
  int info_result = lib_raw.adjust_sizes_info_only();

  // Capture the geometry the metadata path believes is correct.
  unsigned meta_iwidth = lib_raw.imgdata.sizes.iwidth;
  unsigned meta_iheight = lib_raw.imgdata.sizes.iheight;
  (void)info_result;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Route 2: drive the decoder-info / name sibling APIs on the same state.
  libraw_decoder_info_t decoder_info;
  lib_raw.get_decoder_info(&decoder_info);
  const char *fname = lib_raw.unpack_function_name();
  (void)fname;

  // Route 3: raw2image() builds the working image array directly, a distinct
  // path from the dcraw_process() pipeline. Exercise it first.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Metamorphic oracle: once raw2image has run, the working geometry must be
  // consistent with the sizes the metadata-only pass reported. A mismatch
  // here (when both succeeded) indicates the two size-computation paths
  // disagree, which no sanitizer would flag.
  if (info_result == LIBRAW_SUCCESS) {
    unsigned img_iwidth = lib_raw.imgdata.sizes.iwidth;
    unsigned img_iheight = lib_raw.imgdata.sizes.iheight;
    if (meta_iwidth != 0 && meta_iheight != 0 && img_iwidth != 0 &&
        img_iheight != 0) {
      if (meta_iwidth != img_iwidth || meta_iheight != img_iheight) {
        fprintf(stderr,
                "[oracle:size-consistency] adjust_sizes_info_only reported "
                "%ux%u but raw2image yields %ux%u\n",
                meta_iwidth, meta_iheight, img_iwidth, img_iheight);
        std::abort();
      }
    }
  }

  // free the raw2image buffer so dcraw_process rebuilds cleanly.
  lib_raw.free_image();

  // Pick interpolation mode from the fuzzed bytes so mutations explore the
  // full option space rather than a fixed loop.
  int modes[] = {0, 1, 2, 3, 4, 11, 12};
  int mode = modes[data[0] % (sizeof(modes) / sizeof(modes[0]))];
  lib_raw.output_params_ptr()->user_qual = mode;

  // Vary output bit depth / colour options from input to reach distinct
  // code in the postprocessing region.
  lib_raw.output_params_ptr()->output_bps = (data[1] & 1) ? 16 : 8;
  lib_raw.output_params_ptr()->half_size = (data[2] & 1);
  lib_raw.output_params_ptr()->four_color_rgb = (data[3] & 1);

  // Anchored call: this is the known crash site's pipeline.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Route 4: export both memory image and thumbnail from the processed
  // state, reaching exporter code after the anchored call (runs only on a
  // fixed build where dcraw_process no longer crashes).
  int errcode = 0;
  libraw_processed_image_t *image = lib_raw.dcraw_make_mem_image(&errcode);
  if (image) {
    // sanity oracle: declared data size must match width*height*colors*bps/8
    size_t expect = (size_t)image->width * image->height * image->colors *
                    (image->bits / 8);
    if (image->type == LIBRAW_IMAGE_BITMAP && expect != 0 &&
        image->data_size != expect) {
      fprintf(stderr,
              "[oracle:image-size] data_size=%u but w*h*c*bps/8=%zu\n",
              image->data_size, expect);
      std::abort();
    }
    lib_raw.dcraw_clear_mem(image);
  }

  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&errcode);
    if (thumb)
      lib_raw.dcraw_clear_mem(thumb);
  }

  return 0;
}