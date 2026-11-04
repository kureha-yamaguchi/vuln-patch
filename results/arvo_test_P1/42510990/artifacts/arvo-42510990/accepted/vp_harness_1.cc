// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// Sibling-bug harness for the WriteToU8Stage::ProcessRow / LowMemoryRenderPipeline
// SEGV. Root cause: when the render pipeline produces the final 8-bit output, the
// per-row processing assumes the input row buffers extend to RoundUpTo(xsize,
// Lanes) and that the output stride/dimensions are consistent with the frame
// dimensions. A frame whose dimensions, upsampling, group layout or origin do
// not line up with the allocated row buffers lets ProcessRow Load() past the
// end of a channel row.
//
// The only public route into that region is the decoder: feed the codestream,
// subscribe to FULL_IMAGE, request the pixel buffer and let it render. This
// harness drives JxlDecoderProcessInput down into FinalizeFrame -> Flush ->
// FinalizeDecoding -> render pipeline, exploring around the anchor PoC by:
//   - varying output pixel format / channels / type from the fuzzer input,
//   - re-running the decode a second time on the same bytes (re-entrant use),
//   - optionally exercising the streaming / flush path.
//
// Bytes-to-API mapping matches the reference djxl_fuzzer: the main payload is
// passed verbatim to JxlDecoderSetInput; a few trailing bytes select options.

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

// Drive the decoder all the way to full-image rendering with a chosen pixel
// format, returning true if we reached a full image.
bool RunDecode(const uint8_t* jxl, size_t size, const JxlPixelFormat& format,
               bool use_streaming, bool keep_orientation, bool coalescing,
               uint32_t seed) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return false;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  std::mt19937 mt(seed);
  std::exponential_distribution<> dis_streaming(128.0);

  size_t provided = 0;  // amount of input fed so far (streaming)
  if (!use_streaming) {
    JxlDecoderSetInput(dec.get(), jxl, size);
    JxlDecoderCloseInput(dec.get());
  } else {
    provided = std::min<size_t>(size, 1 + mt() % (size ? size : 1));
    JxlDecoderSetInput(dec.get(), jxl, provided);
  }

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  bool reached_full = false;
  bool tested_flush = false;
  const size_t max_pixels = 1u << 22;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return reached_full;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!use_streaming) return reached_full;
      if (provided >= size) {
        JxlDecoderCloseInput(dec.get());
        // Give the decoder the remainder; if already closed and nothing left,
        // bail.
        if (provided >= size) {
          // Nothing more to provide.
          // Feed remaining (which is zero) then let it finish/error.
        }
      }
      // Release consumed and feed a bit more.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = (provided >= remaining) ? (provided - remaining) : 0;
      size_t next = provided;
      if (provided < size) {
        size_t chunk = 1 + mt() % (size - provided ? size - provided : 1);
        next = std::min(size, provided + chunk);
      }
      if (next == provided && provided >= size) {
        JxlDecoderCloseInput(dec.get());
        return reached_full;
      }
      provided = next;
      JxlDecoderSetInput(dec.get(), jxl + consumed, provided - consumed);
      if (provided >= size) JxlDecoderCloseInput(dec.get());
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return reached_full;
      }
      if ((uint64_t)info.xsize * info.ysize > max_pixels) {
        return reached_full;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Just continue; we accept whatever the stream declares.
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return reached_full;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        return reached_full;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview exercises a separate render path; keep going.
    } else if (status == JXL_DEC_FRAME) {
      // nothing special
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return reached_full;
      }
      // Guard against absurd allocations but still allow large images that may
      // mis-match the pipeline's row allocations.
      if (buffer_size > (size_t)1 << 30) return reached_full;
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        return reached_full;
      }
      // In streaming mode, after setting the out buffer, try a flush once we've
      // seen roughly half the input. This forces an early render through the
      // same low-memory render pipeline region.
      if (use_streaming && !tested_flush && provided >= size / 2) {
        tested_flush = true;
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      reached_full = true;
      // Continue to pick up any further frames in multi-frame streams, which
      // can drive the render pipeline with varying frame origins / blending.
    } else if (status == JXL_DEC_SUCCESS) {
      return reached_full;
    } else {
      // Unexpected / unhandled event.
      return reached_full;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Match the reference target: use the final 4 bytes as a flag word selecting
  // decode options, and feed the remaining bytes verbatim to the decoder (this
  // keeps the recorded PoC valid as a seed).
  if (size < 4) return 0;
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  auto getFlag = [&flags](uint32_t mod) -> uint32_t {
    uint32_t v = flags % mod;
    flags /= mod;
    return v;
  };

  bool get_alpha = getFlag(2) != 0;
  bool get_grayscale = getFlag(2) != 0;
  bool use_streaming = getFlag(2) != 0;
  bool keep_orientation = getFlag(2) != 0;
  bool coalescing = getFlag(2) != 0;
  JxlDataType type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16 + 1));
  JxlEndianness endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN + 1));
  uint32_t align = getFlag(17);
  uint32_t seed = flags;

  uint32_t channels = (get_grayscale ? 1u : 3u) + (get_alpha ? 1u : 0u);
  JxlPixelFormat format = {channels, type, endianness, align};

  // Primary, most-direct route: full decode -> render pipeline -> ProcessRow.
  bool reached =
      RunDecode(payload, payload_size, format, use_streaming, keep_orientation,
                coalescing, seed);

  // Explore a sibling route: re-run the SAME parsed bytes with a different
  // channel layout (toggle alpha). WriteToU8Stage sizes its output per
  // has_alpha_/rgba_, so the alpha-present path exercises an extra channel row
  // Load with the same (possibly mismatched) xsize. This is re-entrant use of
  // the same codestream through a fresh decoder.
  if (reached) {
    uint32_t alt_channels = channels ^ 1u;  // flip alpha presence
    if (alt_channels == 0) alt_channels = (get_grayscale ? 1u : 3u);
    JxlPixelFormat alt_format = {alt_channels, type, endianness, align};
    RunDecode(payload, payload_size, alt_format, use_streaming, keep_orientation,
              !coalescing, seed ^ 0x9e3779b9u);
  }

  return 0;
}