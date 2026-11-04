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

// --- The reference harness crashes inside dcraw_process()/convert_to_rgb(),
//     reached generically via the InterpolationOptions loop. The already-found
//     sibling is convert_to_rgb(). The root cause is the colour-conversion /
//     interpolation stage trusting metadata-derived image geometry and colour
//     tables that the parsed RAW stream can push out of range, so a global
//     table (colour matrices etc.) is indexed with a value taken from the
//     untrusted header.
//
//     This harness anchors the same bytes-to-API mapping (open_buffer over the
//     raw (data,size) buffer, then unpack) so the recorded PoC remains a valid
//     seed, but EXPLORES the touched region along different paths before the
//     anchoring call:
//       - it first queries the parsed metadata and runs the lighter-weight
//         dcraw_make_mem_image() / raw2image paths and alternate output modes,
//         which exercise sibling entry points into the colour-conversion and
//         geometry code without going straight through the generic loop;
//       - then it adds metamorphic / invariant oracles over the parsed image
//         geometry that no sanitizer checks, catching a fix that merely clamps
//         the crashing access while leaving the inconsistent geometry in place;
//       - only then does it anchor the known crash via dcraw_process().

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void geometry_oracle(LibRaw &lib_raw) {
  // Relations that must hold for ANY correct parse of the geometry metadata.
  // These are derived from the raw header and feed the colour-conversion /
  // interpolation stage; if they are inconsistent, the downstream indexing
  // (the root cause of the global-buffer-overflow) is operating on bogus
  // bounds even if a point-fix clamped the single faulting read.
  libraw_image_sizes_t &s = lib_raw.imgdata.sizes;

  const unsigned raw_w = s.raw_width;
  const unsigned raw_h = s.raw_height;
  const unsigned w = s.width;
  const unsigned h = s.height;

  // Visible area must fit inside the raw sensor area; the margins must too.
  if (raw_w != 0 && raw_h != 0) {
    unsigned need_w = (unsigned)s.left_margin + w;
    unsigned need_h = (unsigned)s.top_margin + h;
    if (w > raw_w || h > raw_h ||
        (s.left_margin != 0 && need_w > raw_w) ||
        (s.top_margin != 0 && need_h > raw_h)) {
      fprintf(stderr,
              "[oracle:geometry] visible/margin area exceeds raw sensor "
              "(raw=%ux%u vis=%ux%u margins=%u,%u)\n",
              raw_w, raw_h, w, h, s.left_margin, s.top_margin);
      std::abort();
    }
  }

  // The number of colours must be a sane small value; convert_to_rgb and the
  // interpolators index colour tables with per-pixel colour indices in
  // [0, colors). A value that doesn't fit the fixed-size colour tables is
  // exactly the kind of out-of-range index that drives the overflow.
  int colors = lib_raw.imgdata.idata.colors;
  if (colors < 0 || colors > 4) {
    fprintf(stderr,
            "[oracle:colors] idata.colors=%d out of valid range [0,4]\n",
            colors);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bounds so the PoC stays a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR MAPPING (verbatim): the same bytes-to-API construction the PoC was
  // shaped for.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --- EXPLORE BEFORE ANCHOR: touch the parsed state through sibling entry
  //     points that the reference harness never calls, so that on the fixed
  //     build we gain real coverage, and on the vulnerable build we may trip a
  //     sibling fault before reaching the known crash site.

  // Invariant checks straight off the header-derived geometry.
  geometry_oracle(lib_raw);

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Re-check geometry after unpack: unpack can rewrite sizes from stream data.
  geometry_oracle(lib_raw);

  // Drive raw2image: an alternate path that copies the unpacked raw buffer into
  // the working image using the same geometry fields that the colour stage
  // trusts. This exercises the geometry-indexing root cause via a different
  // entry point than dcraw_process().
  int r2i = lib_raw.raw2image();
  if (r2i == LIBRAW_SUCCESS) {
    // adjust_sizes / subtract_black style preprocessing via mem image on a
    // conservative (no-interpolation) mode first. This reaches convert_to_rgb
    // and the colour tables along the Linear path specifically.
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(Linear);
    lib_raw.output_params_ptr()->half_size = 1;

    int pp = lib_raw.dcraw_process();
    if (pp == LIBRAW_SUCCESS) {
      int errc = 0;
      libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
      if (img) {
        // Metamorphic/invariant: a memory image's declared byte count must
        // match its own width*height*colors*(bits/8). A mismatch means the
        // geometry that sized the buffer disagrees with the geometry used to
        // fill it -- the same class of inconsistency that lets the colour
        // conversion read past a buffer.
        if (img->type == LIBRAW_IMAGE_BITMAP) {
          unsigned long long expect =
              (unsigned long long)img->width * img->height * img->colors *
              (img->bits / 8);
          if (expect != (unsigned long long)img->data_size) {
            fprintf(stderr,
                    "[oracle:memimage] data_size=%u disagrees with "
                    "w*h*c*(bits/8)=%llu (w=%u h=%u c=%u bits=%u)\n",
                    img->data_size, expect, img->width, img->height,
                    img->colors, img->bits);
            LibRaw::dcraw_clear_mem(img);
            std::abort();
          }
        }
        LibRaw::dcraw_clear_mem(img);
      }
    }
    // Reset for a fresh pass through the generic loop below.
    lib_raw.recycle();
    if (lib_raw.open_buffer(
            const_cast<char *>(reinterpret_cast<const char *>(data)), size) !=
        LIBRAW_SUCCESS) {
      return 0;
    }
    if (lib_raw.unpack() != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  // --- ANCHOR: the known crash path. Run each interpolation mode; the first
  //     one that would overflow reproduces the original report. We drive the
  //     modes explicitly (not with the reference harness's buggy
  //     sizeof(options) loop) so every mode is actually exercised on the fixed
  //     build.
  const InterpolationOptions options[] = {Linear, Vng, Ppg,        Ahd,
                                          Dcb,    Dht, AhdModified};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
    // Post-process geometry sanity; a corrupted colour-conversion run can leave
    // the output sizes inconsistent without crashing on a point-fixed build.
    geometry_oracle(lib_raw);
  }

  return 0;
}