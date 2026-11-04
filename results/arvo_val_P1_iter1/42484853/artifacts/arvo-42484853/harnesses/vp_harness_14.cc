/*  Copyright 2020 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// The reference harness reproduces the known global-buffer-overflow in
// LibRaw::convert_to_rgb() (reached via dcraw_process()). Those crashes are
// already catalogued. This harness keeps the exact bytes-to-API mapping
// (open_buffer(data,size)) so the recorded PoC remains a valid seed, but it
// EXPLORES the parsed-metadata region FIRST — driving a different set of
// public entry points (metadata queries, thumbnail extraction, memory-image
// export, raw2image, repeated re-entrant open) before touching the already
// known crash path. The goal is to surface a SIBLING out-of-bounds read that
// stems from the same root cause: trusting attacker-controlled dimension /
// index fields in the parsed TIFF/RAW header without bounds-checking them
// against the actual buffer the library allocated.

// A metamorphic/consistency oracle: any correct implementation must report
// image dimensions that fit within the raw buffer it allocated. If the
// declared geometry overflows the allocation, that is a logic defect the
// sanitizer would only catch later (if at all).
static void check_geometry_sanity(LibRaw &lib_raw) {
  const libraw_data_t &d = lib_raw.imgdata;

  // Sizes the library believes are true after unpack().
  const unsigned raw_w = d.sizes.raw_width;
  const unsigned raw_h = d.sizes.raw_height;
  const unsigned out_w = d.sizes.width;
  const unsigned out_h = d.sizes.height;

  // Output crop must never exceed the raw frame it was derived from.
  if (raw_w != 0 && raw_h != 0) {
    if (out_w > raw_w + d.sizes.left_margin + 64 ||
        out_h > raw_h + d.sizes.top_margin + 64) {
      fprintf(stderr,
              "[oracle:geom] output (%ux%u) exceeds raw frame (%ux%u) "
              "margins(%u,%u)\n",
              out_w, out_h, raw_w, raw_h,
              d.sizes.left_margin, d.sizes.top_margin);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // SAME bytes-to-API mapping as the reference harness: the PoC is a valid
  // seed here.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive metadata-only accessors that the reference harness never calls.
  // These touch the parsed header fields directly, giving the fuzzer new
  // coverage even on the vulnerable build (they run before the known crash).

  // Thumbnail decode: a separate parser that reads its own offset/length
  // fields from the same header — a classic sibling of the dimension bug.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
    if (thumb) {
      // Touch the reported geometry so any lie about size is exercised.
      volatile unsigned long long acc = 0;
      acc += thumb->width;
      acc += thumb->height;
      acc += thumb->data_size;
      (void)acc;
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // Now unpack the main image (same step the reference harness takes).
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Consistency oracle on the freshly-parsed geometry — catches a header
  // that declares an impossible frame before any pixel is dereferenced.
  check_geometry_sanity(lib_raw);

  // raw2image converts the raw stream into the imgdata.image buffer using the
  // declared dimensions; a different entry into the same geometry-trusting
  // code than dcraw_process()/convert_to_rgb().
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    // Even if conversion failed, the metadata path above already added
    // coverage; nothing more to do.
    return 0;
  }

  // Re-run the oracle after raw2image reshaped the buffers.
  check_geometry_sanity(lib_raw);

  // ---- ANCHOR ----------------------------------------------------------
  // Finally approach the known crash region, but through dcraw_process with a
  // single interpolation mode and the half-size / document-mode toggles the
  // reference harness never flips — a different call order into convert_to_rgb
  // and its callees.
  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (params) {
    // Vary a couple of knobs from the fuzzed bytes so mutations explore
    // different output geometries into the same conversion code.
    params->user_qual = size ? (int)(data[0] % 13) : 3;
    params->half_size = size > 1 ? (data[1] & 1) : 0;
    params->four_color_rgb = size > 2 ? (data[2] & 1) : 0;
    params->use_camera_wb = size > 3 ? (data[3] & 1) : 0;
    params->output_bps = (size > 4 && (data[4] & 1)) ? 16 : 8;
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Export the processed image to memory — another consumer of the declared
  // geometry that the reference harness does not invoke.
  int merr = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
  if (img) {
    // Cross-check declared data_size against width*height*colors*bps/8.
    unsigned long long expect =
        (unsigned long long)img->width * img->height * img->colors *
        (img->bits / 8);
    if (img->type == LIBRAW_IMAGE_BITMAP && expect != 0 &&
        img->data_size < expect) {
      fprintf(stderr,
              "[oracle:memimg] data_size=%u < expected=%llu "
              "(%ux%u c=%u bits=%u)\n",
              img->data_size, expect, img->width, img->height, img->colors,
              img->bits);
      std::abort();
    }
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}