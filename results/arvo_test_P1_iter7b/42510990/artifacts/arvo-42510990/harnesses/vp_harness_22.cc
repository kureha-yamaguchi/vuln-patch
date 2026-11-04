// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// H1 variant harness: drive the recorded modular-frame PoC through the normal
// (non-streaming, full-decode) finalize path so that FinalizeFrame -> Flush ->
// ModularFrameDecoder::FinalizeDecoding runs WITHOUT the early-flush force-draw
// branch, then additionally re-run the SAME parsed bytes through a second,
// independent decoder configured with a DIFFERENT output route
// (JxlDecoderSetImageOutCallback instead of a flat output buffer) so the
// render pipeline's WriteToPixelCallback stage is exercised on the same
// geometry.  The second decoder also subscribes to a different event set and
// explicitly requests the ICC color profile via JxlDecoderGetColorAsEncodedProfile
// (a public entry point no accepted harness in this set calls), opening a new
// route into the decode region.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <mutex>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

struct CallbackData {
  size_t xsize = 0;
  size_t ysize = 0;
  std::mutex mu;
  uint32_t acc = 0;
};

// Pixel callback: forces the render pipeline through the WriteToPixelCallback
// stage (GetWriteToPixelCallbackStage -> ProcessRow -> Load) with the same
// frame geometry as the full-image path.
void PixelCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                   const void* pixels) {
  CallbackData* d = static_cast<CallbackData*>(opaque);
  const std::lock_guard<std::mutex> lock(d->mu);
  if (num_pixels && pixels) {
    d->acc += *static_cast<const uint8_t*>(pixels);
  }
}

// Route A: standard full-decode (non-streaming), drive to completion so
// FinalizeFrame->Flush->FinalizeDecoding runs on the non-partial path.
// This mirrors the reference harness's byte-to-API mapping exactly: the whole
// (data,size) buffer is handed to JxlDecoderSetInput with no prefix consumed.
void RunFullDecode(const uint8_t* data, size_t size, bool keep_orientation,
                   JxlThreadParallelRunner_t runner_fn, void* runner_opaque) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  JxlDecoderSetParallelRunner(dec.get(), runner_fn, runner_opaque);
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);

  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool have_info = false;
  JxlPixelFormat format = {3, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) break;
    if (status == JXL_DEC_NEED_MORE_INPUT) break;
    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // nothing
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buf_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size)) {
        break;
      }
      pixels.resize(buf_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // keep going; there may be more frames
    } else {
      break;
    }
    (void)have_info;
  }
}

// Route B: same bytes, DIFFERENT output route (pixel callback), plus a public
// color-profile query that no accepted harness exercises. This drives the same
// frame geometry into the WriteToPixelCallback render-pipeline stage.
void RunCallbackDecode(const uint8_t* data, size_t size,
                       JxlThreadParallelRunner_t runner_fn,
                       void* runner_opaque) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  JxlDecoderSetParallelRunner(dec.get(), runner_fn, runner_opaque);
  JxlDecoderSetKeepOrientation(dec.get(), false);

  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  CallbackData cb;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) break;
    if (status == JXL_DEC_NEED_MORE_INPUT) break;
    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        cb.xsize = info.xsize;
        cb.ysize = info.ysize;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Public color-profile entry points not called by any accepted harness.
      JxlColorEncoding enc;
      memset(&enc, 0, sizeof(enc));
      (void)JxlDecoderGetColorAsEncodedProfile(
          dec.get(), JXL_COLOR_PROFILE_TARGET_DATA, &enc);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(dec.get(), &format,
                                                           PixelCallback,
                                                           &cb)) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // keep going
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a few control bits from the tail, as the reference harness does, so
  // the fuzzer owns options; but DO NOT consume any bytes from the front: the
  // codestream bytes handed to the API must start at data[0] exactly like the
  // reference harness's PoC mapping.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  const bool keep_orientation = (flags & 1u) != 0;
  const bool do_callback_route = (flags & 2u) != 0;

  // The full codestream buffer is (data, size) verbatim. This preserves the
  // reference harness's byte-to-API mapping so the recorded PoC still triggers.
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);
  JxlThreadParallelRunner_t runner_fn =
      runner ? JxlThreadParallelRunner : nullptr;
  void* runner_opaque = runner ? runner.get() : nullptr;

  // Route B first (new route) when selected, so on the FIXED build the new
  // pixel-callback path is explored before the anchored full-decode call.
  if (do_callback_route) {
    RunCallbackDecode(data, size, runner_fn, runner_opaque);
  }

  // Anchor: the standard full-decode path (FinalizeFrame -> Flush ->
  // FinalizeDecoding on the non-partial route).
  RunFullDecode(data, size, keep_orientation, runner_fn, runner_opaque);

  return 0;
}