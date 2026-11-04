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
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

int external_code = 0;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool decode_boxes;
  bool coalescing;
  uint32_t random_seed;
};

struct CbData {
  size_t xsize = 0;
  size_t ysize = 0;
  std::mutex mu;
  uint32_t value = 0;
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CbData* d = static_cast<CbData*>(opaque);
  if (x + num_pixels > d->xsize) abort();
  if (y >= d->ysize) abort();
  if(num_pixels && !pixels) abort();
  const std::lock_guard<std::mutex> lock(d->mu);
  d->value += *static_cast<const uint8_t*>(pixels);
}

// Drive the decoder fully, with flushing at various points — this route pushes
// into FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
// LowMemoryRenderPipeline::ProcessBuffers -> RenderRect -> WriteToU8Stage.
bool DecodeFull(const uint8_t* jxl, size_t size, const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);
  JxlDecoderSetRenderSpotcolors(dec.get(), JXL_TRUE);

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  std::vector<uint8_t> pixels;
  CbData cbdata;
  bool flushed_once = false;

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
      cbdata.xsize = info.xsize;
      cbdata.ysize = info.ysize;
      // Bound work.
      if (static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
        return false;
      }
    } else if (status == JXL_DEC_FRAME) {
      // nothing
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec.get(), &format, OutCallback,
                                          &cbdata)) {
          return false;
        }
      } else {
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size())) {
          return false;
        }
      }
      // Attempt an early flush — drives Flush() into the render pipeline
      // before the frame is fully decoded, exercising the force_draw path.
      if (!flushed_once) {
        flushed_once = true;
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      Consume_void(pixels);
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      return false;
    }
  }
}

void Consume_void(const std::vector<uint8_t>& v) {
  for (uint8_t b : v) external_code ^= b;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) abort();
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);

  DecodeFull(data, size, spec);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}