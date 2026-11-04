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

// Run a full decode cycle driving the preview-decode path (is_preview=true)
// inside JxlDecoderProcessCodestream, then the frame path, exercising the
// render pipeline / FinalizeDecoding / Flush geometry assumptions.
// Returns a small fingerprint of the observed basic info geometry (0 if none).
uint64_t RunDecode(const uint8_t* data, size_t size, bool keep_orientation,
                   bool coalescing, bool want_preview, bool use_streaming,
                   uint32_t channels, JxlDataType out_type,
                   JxlEndianness endian, size_t align, uint32_t seed) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  int events = JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING | JXL_DEC_FRAME |
               JXL_DEC_FULL_IMAGE;
  if (want_preview) events |= JXL_DEC_PREVIEW_IMAGE;

  if (JXL_DEC_SUCCESS != JxlDecoderSubscribeEvents(dec.get(), events)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return 0;
  }
  // These options feed frame_origin_ / blending consistency downstream.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  JxlPixelFormat format = {channels, out_type, endian, align};

  std::mt19937 mt(seed);
  std::exponential_distribution<> dis_streaming(128.0);

  // Streaming feed setup.
  size_t streaming_size = 0;
  size_t leftover = size;
  const uint8_t* next_in = data;

  if (!use_streaming) {
    JxlDecoderSetInput(dec.get(), data, size);
    JxlDecoderCloseInput(dec.get());
  }

  uint64_t fingerprint = 0;
  bool have_basic = false;
  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> image_pixels;
  size_t px = 0, py = 0;
  bool tested_flush = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!use_streaming) break;
      if (leftover == 0) break;
      // Release remaining input and grow the available window.
      size_t released = JxlDecoderReleaseInput(dec.get());
      next_in += (streaming_size - released);
      leftover -= (streaming_size - released);
      size_t chunk =
          std::min<size_t>(leftover, 1 + size_t(dis_streaming(mt) * size));
      if (chunk == 0) chunk = leftover;
      streaming_size = released + chunk;
      if (streaming_size > leftover) streaming_size = leftover;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetInput(dec.get(), next_in, streaming_size)) {
        break;
      }
      if (streaming_size == leftover) JxlDecoderCloseInput(dec.get());
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      have_basic = true;
      // Geometry fingerprint: stable across independent decodes of same input.
      fingerprint = (uint64_t(info.xsize) << 40) ^
                    (uint64_t(info.ysize) << 16) ^
                    (uint64_t(info.num_color_channels) << 8) ^
                    uint64_t(info.have_preview ? 1u : 0u);
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Just continue; no buffer needed.
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // Drive the preview decode path (is_preview=true in
      // JxlDecoderProcessCodestream -> DecodeFrame). This forces a render
      // pipeline over the preview-frame geometry, a different path than the
      // full-frame PoC.
      size_t bufsize = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bufsize)) {
        break;
      }
      preview_pixels.resize(bufsize ? bufsize : 1);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded through the render pipeline. Keep going.
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      // Reading the frame header exercises frame-geometry parsing.
      JxlDecoderGetFrameHeader(dec.get(), &fh);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bufsize = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bufsize)) {
        break;
      }
      image_pixels.resize(bufsize ? bufsize : 1);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, image_pixels.data(),
                                      image_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // If streaming, try a flush on the next frame to exercise the
      // partial/early Flush() path through FinalizeDecoding.
      if (use_streaming && !tested_flush) {
        tested_flush = true;
        JxlDecoderFlushImage(dec.get());
      }
      // Continue to allow multiple frames / preview+main sequencing.
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // Error or any other status: stop.
      break;
    }
  }

  (void)have_basic;
  (void)px;
  (void)py;
  return fingerprint;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep highway target selection consistent with the project fuzzer so the
  // SSE4/AVX2 SIMD lanes in the render pipeline are exercised.
  static const auto targets = hwy::SupportedAndGeneratedTargets();

  if (size < 8) return 0;

  // Carve decode-option control bytes from the TAIL (so the PoC's leading
  // codestream bytes are passed to the API verbatim, preserving the seed's
  // bytes-to-API mapping). The library reads the (jxl,size) payload the same
  // way the reference harness does: pass the leading bytes unchanged.
  uint32_t ctrl = 0;
  memcpy(&ctrl, data + size - 4, 4);
  size_t payload_size = size - 4;  // mirror reference harness tail-stripping

  // Explicit controlling fields — give the fuzzer the whole range, no clamps
  // beyond what the API strictly requires.
  bool keep_orientation = (ctrl >> 0) & 1;
  bool coalescing = (ctrl >> 1) & 1;
  bool want_preview = (ctrl >> 2) & 1;
  bool use_streaming = (ctrl >> 3) & 1;
  uint32_t channel_sel = (ctrl >> 4) & 3;  // 0..3
  uint32_t channels = 1 + channel_sel;     // 1..4 channels
  JxlDataType out_type =
      static_cast<JxlDataType>((ctrl >> 6) % (JXL_TYPE_FLOAT16 + 1));
  JxlEndianness endian =
      static_cast<JxlEndianness>((ctrl >> 10) % (JXL_BIG_ENDIAN + 1));
  size_t align = (ctrl >> 12) & 0xF;  // 0..15
  uint32_t target_idx = (ctrl >> 16) % (targets.empty() ? 1 : targets.size());
  uint32_t seed = ctrl ^ static_cast<uint32_t>(size);

  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[target_idx]);
  }

  // First decode: the preview-forcing / streaming-flush route. This is the
  // NEW route into the render-pipeline region (preview is_preview=true path
  // via JxlDecoderProcessCodestream), distinct from the accepted set.
  uint64_t fp1 =
      RunDecode(data, payload_size, keep_orientation, coalescing, want_preview,
                use_streaming, channels, out_type, endian, align, seed);

  // METAMORPHIC ORACLE: re-decode the identical bytes with the *same* options
  // but non-streaming full-input feed. The parsed geometry (basic info) must
  // be identical regardless of streaming chunking: any correct implementation
  // reports the same xsize/ysize/channels/have_preview for the same bytes.
  // A divergence here would indicate geometry parsed inconsistently across
  // code paths — the same consistency assumption the crash violates.
  uint64_t fp2 =
      RunDecode(data, payload_size, keep_orientation, coalescing, want_preview,
                /*use_streaming=*/false, channels, out_type, endian, align,
                seed);

  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(0);
  }

  // Only assert when both runs actually produced a geometry fingerprint,
  // so we never report on inputs the library rejected before basic info.
  if (fp1 != 0 && fp2 != 0 && fp1 != fp2) {
    fprintf(stderr,
            "[oracle:basic_info_geometry] streaming vs full-input decode "
            "disagree on parsed geometry: %llu != %llu\n",
            (unsigned long long)fp1, (unsigned long long)fp2);
    std::abort();
  }

  return 0;
}