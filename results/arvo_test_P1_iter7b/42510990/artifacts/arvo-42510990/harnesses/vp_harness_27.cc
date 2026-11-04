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

// H3 route: drive the decoder through the PREVIEW frame decode path.
//
// JxlDecoderProcessCodestream, when metadata.m.have_preview is set and the
// caller subscribed to JXL_DEC_PREVIEW_IMAGE, decodes the preview frame via
// DecodeFrame(..., is_preview=true) using its own PassesDecoderState and a
// fresh render pipeline. That path reaches the exact same
// FinalizeFrame -> Flush -> FinalizeDecoding -> RenderRect -> ProcessRow ->
// SIMD Load chain as the recorded PoC, but through a *different* caller of
// FinalizeFrame (JxlDecoderProcessCodestream, not DecodeFrame on the main
// frame) and with is_preview=true. The fix may not have hardened the preview
// geometry-consistency assumption.
//
// The PoC starts with the raw codestream signature 0xff 0x0a; the preview flag
// lives in the SizeHeader/ImageMetadata which the fuzzer bytes control. We let
// libFuzzer mutate the whole input (anchored by the seed PoC) so that it can
// flip have_preview and shape inconsistent preview dimensions. We carve a few
// control bytes from the tail to vary the output pixel format (channels,
// endianness, type, alignment) so that the preview conversion exercises
// different WriteToU8Stage configurations (rgba_/has_alpha_/bytes).

namespace {

int external_code = 0;

void InitTargetsOnce() {
  static bool done = false;
  if (!done) {
    done = true;
    // Default supported targets; leave as-is so SSE4/AVX2 dispatch is live.
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  InitTargetsOnce();

  if (size < 8) return 0;

  // Carve control bytes from the tail (do NOT shrink the codestream that feeds
  // the parser in a way that destroys the anchor: we only *read* the tail, we
  // still pass the full (data,size) to the decoder input).
  const uint8_t ctrl = data[size - 1];
  const bool get_alpha = (ctrl >> 0) & 1;
  const bool get_grayscale = (ctrl >> 1) & 1;
  const bool keep_orientation = (ctrl >> 2) & 1;
  const uint32_t type_sel = (ctrl >> 3) & 0x3;
  const uint32_t endian_sel = (ctrl >> 5) & 0x1;
  const uint32_t align_sel = (ctrl >> 6) & 0x3;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  // Subscribe ONLY to the events needed to force the preview decode branch.
  // Deliberately NOT subscribing to JXL_DEC_FULL_IMAGE here: we want the
  // decoder to decode (not merely skip) the preview frame and stop there, so
  // the exercised render-pipeline path is unambiguously the preview path
  // inside JxlDecoderProcessCodestream.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                         JXL_DEC_PREVIEW_IMAGE)) {
    return 0;
  }

  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }

  // keep_orientation varies the undo-orientation path feeding the pipeline.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);

  // Feed the whole (data,size) unchanged: this keeps the recorded PoC a valid
  // seed (ff 0a ... raw codestream signature) while letting the fuzzer mutate
  // the ImageMetadata to set have_preview and shape the preview dimensions.
  if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), data, size)) {
    return 0;
  }
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlDataType types[4] = {JXL_TYPE_UINT8, JXL_TYPE_UINT16, JXL_TYPE_FLOAT,
                          JXL_TYPE_FLOAT16};
  JxlPixelFormat format;
  format.num_channels = channels;
  format.data_type = types[type_sel];
  format.endianness = endian_sel ? JXL_BIG_ENDIAN : JXL_LITTLE_ENDIAN;
  format.align = (align_sel == 0) ? 0 : (align_sel == 1 ? 1 : (align_sel == 2 ? 8 : 16));

  std::vector<uint8_t> preview_pixels;
  JxlBasicInfo info;
  bool have_info = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
      continue;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      continue;
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // This is the gate into the preview decode: provide a buffer sized
      // exactly as the library asks for. The out-buffer size is derived from
      // the (possibly inconsistent) preview dimensions in the metadata; if
      // those disagree with the render pipeline's allocated storage the
      // ProcessRow Load reads out of bounds regardless of our buffer size.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Guard against absurd allocations so the harness stays fast and does not
      // OOM on its own; the geometry bug does not require a huge buffer.
      if (buffer_size == 0 || buffer_size > (size_t{1} << 28)) {
        break;
      }
      preview_pixels.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
      continue;
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded successfully. Consume the pixels so they are not
      // optimized away, and sanity-check a metamorphic relation: the number of
      // preview pixels reported by basic info must be consistent with the
      // buffer the library demanded. A disagreement here that the library did
      // not itself reject is evidence of the same geometry inconsistency that
      // the crash stems from.
      for (size_t i = 0; i < preview_pixels.size(); i++) {
        external_code ^= preview_pixels[i];
      }
      if (have_info && info.have_preview) {
        size_t px = static_cast<size_t>(info.preview.xsize) *
                    static_cast<size_t>(info.preview.ysize);
        // Lower bound on bytes for the chosen format (type size of 1 for u8).
        size_t min_bytes_per_pixel = channels;  // >=1 byte per channel
        if (px != 0 && min_bytes_per_pixel != 0) {
          // preview_pixels must hold at least px * channels bytes for any
          // correct implementation (u8 lower bound). If it is smaller, the
          // library handed us an under-sized buffer relative to the declared
          // geometry.
          if (!preview_pixels.empty() &&
              preview_pixels.size() < px * min_bytes_per_pixel) {
            fprintf(stderr,
                    "[oracle:preview_buffer_too_small] px*ch=%zu buf=%zu\n",
                    px * min_bytes_per_pixel, preview_pixels.size());
            std::abort();
          }
        }
      }
      break;
    } else {
      // Any unexpected event: stop.
      break;
    }
  }

  (void)external_code;
  return 0;
}