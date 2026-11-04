#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

// This harness opens a NEW ROUTE into the render-pipeline crash region:
// the PREVIEW-image decode path. The recorded PoC reaches
// WriteToU8Stage::ProcessRow via the normal full-image frame finalize.
// Here we subscribe to (and actively request) the PREVIEW image, which makes
// JxlDecoderProcessCodestream take the is_preview=true branch, calling
// DecodeFrame(..., /*is_preview=*/true) -> FinalizeFrame -> Flush ->
// ModularFrameDecoder::FinalizeDecoding -> LowMemoryRenderPipeline ->
// ProcessBuffers -> RenderRect -> ProcessRow -> Load.
//
// This is a different caller of FinalizeFrame than the PoC's path, exercising
// the same frame-geometry consistency assumption (xsize/upsampling/group dims
// vs allocated render-pipeline buffers) that the crash violates. The preview
// frame carries its own dimensions, giving the fuzzer a distinct way to make
// the computed rect/xsize inconsistent with the allocated ImageF storage.
//
// We do NOT re-encode the input: (data, size) is passed verbatim to
// JxlDecoderSetInput exactly as the reference harness does, so the recorded
// PoC remains a valid seed and its mutations drive the preview geometry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4) return 0;

  // Carve a couple of control bits from the tail (same spirit as the reference
  // harness's flag extraction) WITHOUT clamping the geometry-controlling parts
  // of the stream itself: the stream bytes are left fully to the fuzzer.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);

  bool get_alpha = (flags & 1u) != 0;
  bool get_grayscale = (flags & 2u) != 0;
  bool keep_orientation = (flags & 4u) != 0;
  JxlDataType output_type =
      (flags & 8u) ? JXL_TYPE_UINT8 : JXL_TYPE_UINT8;  // keep U8 path -> WriteToU8Stage
  JxlEndianness endianness =
      (flags & 16u) ? JXL_BIG_ENDIAN : JXL_LITTLE_ENDIAN;

  // Vary the active SIMD target like the reference harness, so the Load lane
  // width (and thus the RoundUpTo(xsize, Lanes) over-read) varies across runs.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    size_t sel = (flags >> 5) % targets.size();
    hwy::SetSupportedTargetsForTest(targets[sel]);
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  // Subscribe to preview + frame + full image so both the preview decode path
  // (new route) and the normal path are reachable depending on the stream.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);

  // Verbatim input mapping (anchor): PoC bytes reach the parser unchanged.
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (get_grayscale ? 1u : 3u) + (get_alpha ? 1u : 0u);
  JxlPixelFormat format = {channels, output_type, endianness, 0};

  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> image_pixels;
  JxlBasicInfo info;
  bool have_info = false;

  // Bound the number of process iterations so a stuck/looping stream can't
  // stall the fuzzer.
  for (int iter = 0; iter < 512; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // All input already provided and closed; nothing more to feed.
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Nothing to do; just advance.
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // === THE NEW ROUTE ===
      // Allocate exactly the size the library asks for and hand it over.
      // This forces the preview-frame decode to render into our buffer,
      // driving DecodeFrame(is_preview=true) -> FinalizeFrame -> Flush ->
      // FinalizeDecoding -> render pipeline -> ProcessRow -> Load with the
      // preview frame's (fuzzer-controlled) geometry.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Guard against absurd allocations from a corrupt size.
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
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview successfully produced; touch the bytes so they're not DCE'd.
      volatile uint8_t sink = 0;
      for (size_t i = 0; i < preview_pixels.size(); i += 4096) {
        sink ^= preview_pixels[i];
      }
      (void)sink;
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      JxlDecoderGetFrameHeader(dec.get(), &fh);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      if (buffer_size == 0 || buffer_size > (size_t{1} << 28)) {
        break;
      }
      image_pixels.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, image_pixels.data(),
                                      image_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      volatile uint8_t sink = 0;
      for (size_t i = 0; i < image_pixels.size(); i += 4096) {
        sink ^= image_pixels[i];
      }
      (void)sink;
    } else {
      // Unknown / unhandled status: stop.
      break;
    }
  }

  (void)have_info;

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}