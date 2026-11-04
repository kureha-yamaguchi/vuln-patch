// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Variant-analysis harness for H5: LowMemoryRenderPipeline::RenderRect.
// Route: drive the same codestream through the STREAMING + early-Flush path
// (JxlDecoderFlushImage), which forces the render pipeline (RenderRect ->
// WriteToU8Stage::ProcessRow -> Load) from the progressive/partial branch
// that the single-shot reference harness never exercises. We keep the exact
// byte-to-API mapping of the reference harness (trailing 4 flag bytes carved
// from the end, remainder is the codestream) so the recorded PoC remains a
// valid seed, then explore around it.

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

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  uint32_t random_seed;
};

// Returns the number of pixels reported by basic info, or 0 if not available.
// Runs a STREAMING decode that feeds the input in growing chunks and calls
// JxlDecoderFlushImage as soon as an output buffer is set, forcing the
// partial/progressive render-pipeline path (FrameDecoder::Flush ->
// ModularFrameDecoder::FinalizeDecoding -> RenderRect -> ProcessRow).
int RunStreamingFlush(const uint8_t* jxl, size_t size, const FuzzSpec& spec,
                      size_t* out_xsize, size_t* out_ysize) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation ? JXL_TRUE
                                                                : JXL_FALSE);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing ? JXL_TRUE : JXL_FALSE);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  JxlBasicInfo info;
  bool have_info = false;
  std::vector<uint8_t> pixels;
  bool image_out_set = false;
  bool flushed = false;

  // Streaming parameters: feed the input in chunks, emulating partial input.
  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis(1.0 / 64.0);

  size_t provided = 0;  // bytes made available so far
  bool closed = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release consumed input, extend the window, re-set.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = provided - remaining;
      if (closed) {
        break;  // nothing more we can provide
      }
      size_t chunk = 1 + static_cast<size_t>(dis(mt));
      size_t new_provided = std::min(size, provided + chunk);
      if (new_provided == provided) {
        // No more bytes to add; close and let it finish.
        new_provided = size;
      }
      provided = new_provided;
      // The window we feed starts at `consumed`.
      const uint8_t* window = jxl + consumed;
      size_t window_size = provided - consumed;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetInput(dec.get(), window, window_size)) {
        break;
      }
      if (provided >= size) {
        JxlDecoderCloseInput(dec.get());
        closed = true;
      }
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        if (out_xsize) *out_xsize = info.xsize;
        if (out_ysize) *out_ysize = info.ysize;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // ignore
    } else if (status == JXL_DEC_FRAME) {
      // Allocate and set the output buffer so that a later flush has a target.
      if (have_info) {
        // Gate against pathological sizes like the reference fuzzer does.
        uint64_t px = (uint64_t)info.xsize * (uint64_t)info.ysize;
        if (px == 0 || px > (uint64_t)(1 << 22)) {
          break;
        }
        size_t buf_size = 0;
        if (JXL_DEC_SUCCESS ==
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size)) {
          pixels.assign(buf_size, 0);
          if (JXL_DEC_SUCCESS == JxlDecoderSetImageOutBuffer(
                                     dec.get(), &format, pixels.data(),
                                     pixels.size())) {
            image_out_set = true;
          }
        }
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (have_info && !image_out_set) {
        uint64_t px = (uint64_t)info.xsize * (uint64_t)info.ysize;
        if (px == 0 || px > (uint64_t)(1 << 22)) {
          break;
        }
        size_t buf_size = 0;
        if (JXL_DEC_SUCCESS ==
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size)) {
          pixels.assign(buf_size, 0);
          if (JXL_DEC_SUCCESS == JxlDecoderSetImageOutBuffer(
                                     dec.get(), &format, pixels.data(),
                                     pixels.size())) {
            image_out_set = true;
          }
        }
      }
      // After the buffer is set, attempt an early flush to force the
      // partial render-pipeline path (RenderRect from Flush()).
      if (image_out_set && !flushed) {
        JxlDecoderFlushImage(dec.get());  // may return error; that's fine
        flushed = true;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Got a full frame; try one more flush to exercise re-render paths.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // JXL_DEC_ERROR or anything else: stop.
      break;
    }

    // Opportunistic flush once we have a buffer set, before all input is in,
    // to maximize chances of hitting the progressive/partial branch.
    if (image_out_set && closed == false && !flushed) {
      JxlDecoderFlushImage(dec.get());
      flushed = true;
    }
  }

  JxlDecoderReleaseInput(dec.get());
  return have_info ? 1 : 0;
}

// A single-shot reference-style decode used only as the metamorphic reference
// for reported dimensions (does NOT set image-out buffers, so it stays cheap
// and does not re-walk the exact render path of the streaming decode).
int RunHeaderOnly(const uint8_t* jxl, size_t size, const FuzzSpec& spec,
                  size_t* out_xsize, size_t* out_ysize) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO)) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation ? JXL_TRUE
                                                                : JXL_FALSE);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing ? JXL_TRUE : JXL_FALSE);

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  int have = 0;
  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        if (out_xsize) *out_xsize = info.xsize;
        if (out_ysize) *out_ysize = info.ysize;
        have = 1;
      }
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT || status == JXL_DEC_ERROR ||
               status == JXL_DEC_SUCCESS) {
      break;
    } else {
      break;
    }
  }
  JxlDecoderReleaseInput(dec.get());
  return have;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's byte-to-API mapping: trailing 4 bytes are
  // flags carved from the END of the buffer, the remainder is the codestream.
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) return 0;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ (uint32_t)size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);

  const uint8_t* jxl = data;

  // Pick the SIMD target the same way the reference harness does, so the PoC
  // seeds reach the same N_SSE4 / N_AVX2 code paths under mutation.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // Metamorphic reference: reported dimensions from a cheap header-only decode.
  size_t ref_x = 0, ref_y = 0;
  int ref_ok = RunHeaderOnly(jxl, size, spec, &ref_x, &ref_y);

  // New route: streaming + early-flush decode driving RenderRect from the
  // partial/progressive path.
  size_t str_x = 0, str_y = 0;
  int str_ok = RunStreamingFlush(jxl, size, spec, &str_x, &str_y);

  hwy::SetSupportedTargetsForTest(0);

  // Oracle: the basic image dimensions reported by the decoder must not depend
  // on whether we decode header-only or streaming-with-flush. Any correct
  // implementation reports the same xsize/ysize regardless of delivery mode.
  // A disagreement here would indicate the render/partial path derives a
  // different frame geometry than the header parse -- exactly the kind of
  // geometry inconsistency that underlies the RenderRect OOB.
  if (ref_ok && str_ok) {
    if (ref_x != str_x || ref_y != str_y) {
      fprintf(stderr,
              "[oracle:dim_mismatch] header=(%zu,%zu) streaming=(%zu,%zu)\n",
              ref_x, ref_y, str_x, str_y);
      std::abort();
    }
  }

  return 0;
}