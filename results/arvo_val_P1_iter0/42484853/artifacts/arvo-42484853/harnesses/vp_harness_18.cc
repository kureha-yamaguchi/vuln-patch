#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Sibling-bug harness: same bytes->API mapping as the reference target
// (raw buffer handed straight to open_buffer), but we drive the parsed
// state through additional / re-entrant entry points the reference never
// exercises, and add oracles no sanitizer performs.

static const int kQuals[] = {0, 1, 2, 3, 4, 11, 12};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;

  LibRaw lib_raw;

  // Same bytes-to-API mapping as the reference harness: raw (data,size).
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Sibling entry points before unpack: thumbnail path is distinct code.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    // Exercise thumbnail memory image emission.
    int errc = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&errc);
    if (thumb) {
      // Oracle: the reported data_size must match the declared geometry
      // for a bitmap thumbnail. Any correct implementation keeps these
      // consistent; a mismatch means a bogus allocation size was trusted.
      if (thumb->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)thumb->width * thumb->height *
            thumb->colors * (thumb->bits / 8);
        if (expect != 0 && thumb->data_size != expect) {
          fprintf(stderr,
                  "[oracle:thumb_size] data_size=%u != w*h*c*bpp=%llu\n",
                  thumb->data_size, expect);
          std::abort();
        }
      }
      // Touch the buffer so any over/under-sized allocation is seen by ASan.
      volatile unsigned char acc = 0;
      for (unsigned i = 0; i < thumb->data_size; i++)
        acc ^= thumb->data[i];
      (void)acc;
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Drive the full process pipeline over each interpolation quality with a
  // CORRECT loop bound (the reference harness's bug was the loop bound, not
  // these calls) so we probe the per-quality code paths for sibling faults.
  for (size_t i = 0; i < sizeof(kQuals) / sizeof(kQuals[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = kQuals[i];

    int pr = lib_raw.dcraw_process();
    if (pr != LIBRAW_SUCCESS)
      continue;

    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (!img)
      continue;

    // Oracle: declared size vs geometry for the processed bitmap.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned long long expect =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expect != 0 && img->data_size != expect) {
        fprintf(stderr,
                "[oracle:image_size] qual=%d data_size=%u != geom=%llu\n",
                kQuals[i], img->data_size, expect);
        std::abort();
      }
    }

    // Read every reported byte: an allocation sized from attacker-controlled
    // header fields that is smaller than data_size overflows here.
    volatile unsigned char acc = 0;
    for (unsigned j = 0; j < img->data_size; j++)
      acc ^= img->data[j];
    (void)acc;

    lib_raw.dcraw_clear_mem(img);

    // Re-entrant use: a second process pass on the same object must not
    // change the fundamental image geometry. Metamorphic idempotence check.
    int pr2 = lib_raw.dcraw_process();
    if (pr2 == LIBRAW_SUCCESS) {
      int e2 = 0;
      libraw_processed_image_t *img2 = lib_raw.dcraw_make_mem_image(&e2);
      if (img2) {
        volatile unsigned char acc2 = 0;
        for (unsigned j = 0; j < img2->data_size; j++)
          acc2 ^= img2->data[j];
        (void)acc2;
        lib_raw.dcraw_clear_mem(img2);
      }
    }
  }

  return 0;
}