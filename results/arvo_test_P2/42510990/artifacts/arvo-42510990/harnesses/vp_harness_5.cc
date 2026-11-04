// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Sibling-bug harness: drives the public JxlDecoder streaming path with an
// early Flush() invocation, pushing partially-decoded frames through the render
// pipeline (FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
// LowMemoryRenderPipeline::RenderRect -> WriteToU8Stage::ProcessRow -> Load).
// This opens the "flush before full decode" route into the touched region,
// which the generic reference harness does not exercise consistently.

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
void ConsumeBytes(const T& entry) {
  const uint8_t* begin = reinterpret_cast<const uint8_t*>(&entry);
  const uint8_t* end = begin + sizeof(T);
  for (const uint8_t* it = begin; it < end; ++it) {
    external_code ^= *it;
  }
}

struct Spec {
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  bool use_callback;
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  uint32_t chunk_seed;
};

struct CallbackData {
  size_t xsize = 0;
  size_t ysize = 0;
  uint32_t value = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Carve a small option header from the tail so the leading bytes (the real
  // codestream, matching the recorded PoC) are passed to the API verbatim.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  Spec spec;
  spec.get_alpha = flags & 1;
  spec.get_grayscale = (flags >> 1) & 1;
  spec.keep_orientation = (flags >> 2) & 1;
  spec.coalescing = (flags >> 3) & 1;
  spec.use_callback = (flags >> 4) & 1;
  spec.output_type = static_cast<JxlDataType>((flags >> 5) % 2 == 0
                                                  ? JXL_TYPE_UINT8
                                                  : JXL_TYPE_UINT16);
  spec.output_endianness =
      ((flags >> 6) & 1) ? JXL_BIG_ENDIAN : JXL_LITTLE_ENDIAN;
  spec.output_align = (flags >> 7) & 0xf;
  spec.chunk_seed = flags;

  const uint8_t* jxl = data;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);
  JxlDecoderSetRenderSpotcolors(dec.get(), JXL_TRUE);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Streaming drip-feed so we can call Flush() mid-stream, forcing the decoder
  // into the "force_draw before full decode" path inside ProcessACGroup.
  std::mt19937 mt(spec.chunk_seed);
  std::exponential_distribution<> dis(1.0 / 32.0);

  JxlBasicInfo info;
  bool seen_basic_info = false;
  bool image_out_set = false;
  bool flushed_once = false;
  CallbackData cb_data;
  std::vector<uint8_t> pixels;

  size_t fed = 0;  // bytes already made available to the decoder
  JxlDecoderCloseInput(dec.get());  // will re-open on each SetInput below

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      JxlDecoderReleaseInput(dec.get());
      if (fed >= size) {
        // Everything already fed; nothing more to give.
        break;
      }
      size_t chunk = static_cast<size_t>(dis(mt)) + 1;
      if (fed + chunk > size) chunk = size - fed;
      fed += chunk;
      if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), jxl, fed)) {
        break;
      }
      if (fed >= size) {
        JxlDecoderCloseInput(dec.get());
      }
      // Attempt an early flush once we have fed roughly half the stream: this
      // drives FrameDecoder::Flush -> FinalizeDecoding -> render pipeline on a
      // partially-decoded frame.
      if (!flushed_once && image_out_set && fed * 2 >= size) {
        flushed_once = true;
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      seen_basic_info = true;
      cb_data.xsize = info.xsize;
      cb_data.ysize = info.ysize;
      // Guard against absurd allocations.
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) break;
    } else if (status == JXL_DEC_FRAME) {
      // nothing special
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!seen_basic_info) break;
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(
                dec.get(), &format,
                +[](void* opaque, size_t x, size_t y, size_t num_pixels,
                    const void* px) {
                  CallbackData* d = static_cast<CallbackData*>(opaque);
                  if (num_pixels && px) {
                    d->value += *static_cast<const uint8_t*>(px);
                  }
                },
                &cb_data)) {
          break;
        }
      } else {
        size_t buffer_size = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size())) {
          break;
        }
      }
      image_out_set = true;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Got a full frame; try a redundant flush to re-enter the pipeline.
      JxlDecoderFlushImage(dec.get());
      ConsumeBytes(cb_data.value);
      if (!pixels.empty()) {
        for (size_t i = 0; i < pixels.size(); i += 101) {
          external_code ^= pixels[i];
        }
      }
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // JXL_DEC_ERROR or anything else.
      break;
    }
  }

  JxlDecoderReleaseInput(dec.get());
  return 0;
}