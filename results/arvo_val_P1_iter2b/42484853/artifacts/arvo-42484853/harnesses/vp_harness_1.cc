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

// Sibling-bug probe for the global-buffer-overflow READ of size 4 reached
// through LLVMFuzzerTestOneInput.  The recorded PoC is a TIFF/raw image
// ("II*" little-endian TIFF header) parsed by LibRaw::open_buffer().  The
// original crash is a 4-byte READ past the end of a buffer, which strongly
// points at metadata/pixel-indexing done during unpack() and the subsequent
// image-processing stages, where per-color / per-pixel loops index into
// arrays sized from header fields that the PoC under-sizes or mis-sizes.
//
// The reference harness drives dcraw_process() with a sweep of
// interpolation modes.  To open a DIFFERENT route into the same region we:
//   * keep the exact bytes-to-API mapping (open_buffer(data, size)),
//   * exercise unpack() AND the thumbnail path (unpack_thumb /
//     dcraw_make_mem_thumb), which walks its own header-derived indices,
//   * then run dcraw_process() + dcraw_make_mem_image, which materialises the
//     processed buffer and reads from the raw/color arrays the same way the
//     faulting frame does.
// Each memory image is created and immediately freed so repeated fuzzing
// iterations stay clean.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (match reference harness bound).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Route 1: thumbnail extraction ----
  // unpack_thumb walks header-derived offsets/sizes independently of the
  // main image pipeline; a different index path into the same metadata.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int err = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&err);
    if (thumb) {
      // Touch the returned buffer so an over-sized length field is read.
      volatile unsigned long long acc = 0;
      for (unsigned i = 0; i < thumb->data_size; ++i) {
        acc += thumb->data[i];
      }
      (void)acc;
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // ---- Route 2: full unpack + process + mem image ----
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Drive each interpolation quality as its own pass on a fresh processed
  // state.  Unlike the reference harness (which reuses one LibRaw across all
  // modes and bails on first non-success), here we set the mode, process,
  // and materialise the memory image, which forces the per-pixel copy loops
  // that index the color arrays — the likely home of the 4-byte read.
  const int qualities[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                           3 /*Ahd*/,    4 /*Dcb*/, 11 /*Dht*/,
                           12 /*AhdModified*/};

  for (size_t i = 0; i < sizeof(qualities) / sizeof(qualities[0]); ++i) {
    libraw_output_params_t *params = lib_raw.output_params_ptr();
    if (!params) {
      break;
    }
    params->user_qual = qualities[i];

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // A failed process for one quality mode does not preclude others.
      continue;
    }

    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      volatile unsigned long long acc = 0;
      for (unsigned j = 0; j < img->data_size; ++j) {
        acc += img->data[j];
      }
      (void)acc;
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}