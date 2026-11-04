// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Sibling-bug harness: drives the recorded PoC bytes into the same
// FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
// LowMemoryRenderPipeline render region, but via a DIFFERENT public entry
// route: it uses the *preview* decoding path (JXL_DEC_PREVIEW_IMAGE) and
// explicit rewind/re-decode reuse, calling JxlDecoderGetColorAsEncodedProfile
// / JxlDecoderGetICCProfileSize and friends that the accepted harnesses do
// not call, so the same bytes reach the render pipeline along a route the fix
// did not harden.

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
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

int external_code = 0;

template <typename T>
void Consume(const T& entry) {
  const uint8_t* begin = reinterpret_cast<const uint8_t*>(&entry);
  for (size_t i = 0; i < sizeof(T); ++i) external_code ^= begin[i];
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a few option bits from the tail (mirrors reference's tail-flag idea
  // but is NOT the same mapping; the main payload is still the raw bytes).
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  bool keep_orientation = flags & 1;
  bool coalescing = (flags >> 1) & 1;
  bool want_preview = (flags >> 2) & 1;
  bool use_callback = (flags >> 3) & 1;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                         JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                         JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);
  JxlDecoderSetCoalescing(dec.get(), coalescing ? JXL_TRUE : JXL_FALSE);

  // Anchor: feed the PoC bytes to the API exactly as the reference harness
  // does (whole buffer at once, no prefix, no re-encoding), then close input.
  JxlDecoderSetInput(dec.get(), payload, payload_size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  bool have_info = false;

  JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> frame_pixels;
  std::vector<uint8_t> icc;

  struct CallbackData {
    size_t xsize = 0;
    size_t ysize = 0;
  };
  CallbackData cbdata;
  auto image_callback = +[](void* opaque, size_t x, size_t y,
                            size_t num_pixels, const void* pixels) {
    CallbackData* d = static_cast<CallbackData*>(opaque);
    (void)d;
    if (num_pixels && !pixels) return;
  };

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        Consume(info);
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Exercise ICC-profile query path (route not used by accepted harnesses).
      size_t icc_size = 0;
      if (JXL_DEC_SUCCESS == JxlDecoderGetICCProfileSize(
                                 dec.get(), &format,
                                 JXL_COLOR_PROFILE_TARGET_DATA, &icc_size)) {
        icc.resize(icc_size);
        if (icc_size) {
          JxlDecoderGetColorAsICCProfile(dec.get(), &format,
                                         JXL_COLOR_PROFILE_TARGET_DATA,
                                         icc.data(), icc.size());
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded; drives render pipeline for the preview frame.
      if (!preview_pixels.empty()) Consume(preview_pixels[0]);
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      if (JXL_DEC_SUCCESS == JxlDecoderGetFrameHeader(dec.get(), &fh)) {
        Consume(fh);
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (use_callback) {
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(
                                   dec.get(), &format, image_callback,
                                   &cbdata)) {
          break;
        }
      } else {
        size_t buffer_size = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        frame_pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, frame_pixels.data(),
                                        frame_pixels.size())) {
          break;
        }
      }
      // Force an early flush of the render pipeline along the Flush() route.
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      if (!frame_pixels.empty()) Consume(frame_pixels[0]);
      // Try flushing again on the fully-decoded frame.
      JxlDecoderFlushImage(dec.get());
    } else {
      break;
    }
  }

  (void)want_preview;
  (void)have_info;

  // EXPLORE further: rewind and re-decode the same bytes through the same
  // decoder object (re-entrant reuse route), only subscribing to the pixel
  // events this time, to exercise FinalizeDecoding a second time on reused
  // state.
  JxlDecoderRewind(dec.get());
  if (JXL_DEC_SUCCESS ==
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_FULL_IMAGE | JXL_DEC_FRAME)) {
    JxlDecoderSetInput(dec.get(), payload, payload_size);
    JxlDecoderCloseInput(dec.get());
    std::vector<uint8_t> pix2;
    for (;;) {
      JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT ||
          status == JXL_DEC_SUCCESS) {
        break;
      } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        size_t buffer_size = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        pix2.resize(buffer_size);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                   dec.get(), &format, pix2.data(),
                                   pix2.size())) {
          break;
        }
        JxlDecoderFlushImage(dec.get());
      } else if (status == JXL_DEC_FULL_IMAGE) {
        if (!pix2.empty()) Consume(pix2[0]);
      } else {
        break;
      }
    }
  }

  return 0;
}