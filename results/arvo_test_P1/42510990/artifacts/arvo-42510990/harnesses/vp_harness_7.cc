// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <random>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/resizable_parallel_runner.h"
#include "jxl/resizable_parallel_runner_cxx.h"

namespace {

int external_code = 0;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool use_callback;
  bool keep_orientation;
  bool coalescing;
  uint32_t random_seed;
};

// Decode using the RESIZABLE parallel runner (a different public runner entry
// point than any accepted harness uses), driving the same PoC bytes into the
// render pipeline region (FinalizeDecoding -> RenderRect -> WriteToU8Stage).
bool DecodeJpegXl(const uint8_t* jxl, size_t size, size_t max_pixels,
                  const FuzzSpec& spec) {
  // Resizable parallel runner: NEW route-in, distinct from thread runner.
  auto runner = JxlResizableParallelRunnerMake(nullptr);
  if (!runner) return false;
  // Pick a worker count derived from image dimensions later; start with a
  // reasonable suggestion. Use the public suggestion helper.
  JxlResizableParallelRunnerSetThreads(
      runner.get(), JxlResizableParallelRunnerSuggestThreads(64, 64));

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlResizableParallelRunner,
                                                     runner.get())) {
    return false;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing)) {
    return false;
  }

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Feed all input at once, EXACTLY as the reference harness does for the
  // non-streaming case (this is what keeps the recorded PoC valid as a seed).
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  bool seen_basic_info = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      return false;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      seen_basic_info = true;
      // Resize the runner based on the actual image dimensions: this drives a
      // distinct worker-count path into PrepareForThreads / the group loop.
      uint32_t nt = JxlResizableParallelRunnerSuggestThreads(info.xsize,
                                                             info.ysize);
      JxlResizableParallelRunnerSetThreads(runner.get(), nt);

      if (info.xsize * (uint64_t)info.ysize > max_pixels) {
        return false;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // nothing to do; continue
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetPreviewOutBuffer(
                                 dec.get(), &format, preview_pixels.data(),
                                 preview_pixels.size())) {
        return false;
      }
    } else if (status == JXL_DEC_FRAME) {
      // continue
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!seen_basic_info) return false;
      if (spec.use_callback) {
        // Use the image-out callback route (distinct output-sink path).
        struct CbData {
          size_t xsize;
          size_t ysize;
        } cb_data{info.xsize, info.ysize};
        auto cb = +[](void* opaque, size_t x, size_t y, size_t num_pixels,
                      const void* px) {
          CbData* d = static_cast<CbData*>(opaque);
          if (!d) return;
          if (num_pixels && px) {
            external_code ^= *static_cast<const uint8_t*>(px);
          }
        };
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(
                                   dec.get(), &format, cb, &cb_data)) {
          return false;
        }
      } else {
        size_t buffer_size;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          return false;
        }
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size())) {
          return false;
        }
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // consume
      for (size_t i = 0; i < preview_pixels.size(); i++) {
        external_code ^= preview_pixels[i];
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      for (size_t i = 0; i < pixels.size(); i++) {
        external_code ^= pixels[i];
      }
      // keep processing further frames
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      // Unknown/unhandled status -> stop.
      return false;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // SAME byte-to-flags mapping as the reference harness: last 4 bytes are
  // consumed as a little-endian flag word, and the remainder is the payload.
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) break;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ (uint32_t)size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  (void)getFlag(1);  // was jpeg_to_pixels in reference; keep bit alignment
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  (void)getFlag(1);  // decode_boxes bit in reference; unused here

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  DecodeJpegXl(data, size, max_pixels, spec);

  hwy::SetSupportedTargetsForTest(0);

  return 0;
}