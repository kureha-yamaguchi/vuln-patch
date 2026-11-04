// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// H2 harness: drive FrameDecoder::Flush via the streaming decode + mid-stream
// JxlDecoderFlushImage path, forcing FinalizeFrame->Flush with incomplete AC
// groups. We keep the reference harness's bytes->API mapping (pass (data,size)
// straight to the decoder, last 4 bytes are the flag region) so the recorded
// PoC remains a valid seed, but we FORCE use_streaming and FORCE a flush on
// every chunk boundary rather than leaving it to a flag/heuristic. This exposes
// the early-flush (progressive/partial modular frame) code path.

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

constexpr size_t kStreamingTargetNumberOfChunks = 128;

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

// Streaming decode that aggressively flushes mid-stream to drive
// FrameDecoder::Flush() with incomplete AC groups (early/progressive flush).
void StreamingDecodeWithFlush(const uint8_t* jxl, size_t size,
                              const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  std::mt19937 mt(spec.random_seed);
  std::exponential_distribution<> dis_streaming(kStreamingTargetNumberOfChunks);

  // How much of the input is "available" so far.
  size_t streaming_size = 0;
  size_t leftover = size;

  JxlBasicInfo info;
  bool have_info = false;
  bool image_out_set = false;
  std::vector<uint8_t> pixels;
  bool tested_flush_once = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Provide the next chunk of input.
      if (leftover == 0) {
        // No more input: tell the decoder, then let it finish (this triggers
        // the finalize/flush path on a potentially incomplete frame).
        JxlDecoderCloseInput(dec.get());
        // Continue processing; eventually SUCCESS or ERROR.
        continue;
      }
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      // Grow the available window by a random-ish chunk.
      size_t chunk = 1 + static_cast<size_t>(
                             std::max<double>(0.0, dis_streaming(mt)) * leftover);
      if (chunk > leftover) chunk = leftover;
      if (chunk == 0) chunk = leftover;
      streaming_size += chunk;
      leftover -= chunk;
      // Keep any unconsumed bytes at the front (remaining counts bytes we
      // already gave but decoder didn't consume; they are contiguous at the
      // tail of the previously-set window, which begins at
      // streaming_size - chunk - remaining from original start).
      size_t window_start = streaming_size - remaining;
      if (window_start > size) window_start = size;
      size_t window_len = streaming_size - window_start;
      if (window_start + window_len > size) {
        window_len = size - window_start;
      }
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetInput(dec.get(), jxl + window_start, window_len)) {
        break;
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        break;
      }
      have_info = true;
      // Gate on pixel count to keep executions fast and bounded.
      if ((uint64_t)info.xsize * info.ysize > (1u << 21)) {
        break;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // ignore
    } else if (status == JXL_DEC_EXTENSIONS) {
      // ignore
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // ignore (preview buffer not set -> decoder won't require it)
    } else if (status == JXL_DEC_FRAME) {
      // ignore
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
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
      image_out_set = true;
      // Right after setting the output buffer, before we have all AC groups,
      // force a flush: this drives FinalizeFrame->Flush with incomplete AC,
      // i.e. the H2 early-flush path.
      if (image_out_set) {
        // Deliberately ignore result; a non-success here is fine, the goal is
        // to exercise the Flush code path with a partially-decoded frame.
        JxlDecoderFlushImage(dec.get());
        tested_flush_once = true;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // One more flush after/at full image for good measure; harmless.
      JxlDecoderFlushImage(dec.get());
      // Keep going in case of multiple frames.
    } else if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      // Not driving JPEG reconstruction here.
      break;
    } else if (status == JXL_DEC_BOX) {
      // ignore boxes
    } else {
      break;
    }

    // Periodically force a flush whenever an image-out buffer is set, so that
    // Flush() is invoked repeatedly on an evolving (incomplete->complete)
    // frame state, re-entering FinalizeDecoding each time.
    if (image_out_set) {
      JxlDecoderFlushImage(dec.get());
    }
  }

  (void)tested_flush_once;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool initialized = []() {
    // Pin to a concrete supported target so SIMD paths are exercised
    // deterministically per-process; mutation of flags below selects variety.
    return true;
  }();
  (void)initialized;

  if (size < 4) return 0;

  // Mirror the reference harness: last 4 bytes are the flag region.
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;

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
  spec.random_seed = flags ^ static_cast<uint32_t>(size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  // NOTE: we intentionally do NOT read a use_streaming flag; this harness
  // always streams and always flushes to force the H2 path.
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);

  // Vary the active SIMD target so Load() lane width differs across runs.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  StreamingDecodeWithFlush(data, payload_size, spec);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}