#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

// H3: drive the PREVIEW-frame decode path of JxlDecoderProcessCodestream.
// The reference harness subscribes to JXL_DEC_PREVIEW_IMAGE but is generic;
// here we make the preview path the primary route: we request the preview out
// buffer and let the library decode the preview frame via DecodeFrame(
// ..., is_preview=true), which reaches LowMemoryRenderPipeline::RenderRect /
// WriteToU8Stage::ProcessRow with preview-frame geometry.
//
// We keep the reference harness's byte-to-API mapping for the main input:
// the whole (data, size) is handed to JxlDecoderSetInput unchanged, with no
// length prefix and no re-encoding, so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep SIMD target varying a bit, driven by the last byte (does not consume
  // the main input: we still pass the full (data,size) to the decoder).
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    size_t sel = static_cast<size_t>(data[size - 1]) % targets.size();
    hwy::SetSupportedTargetsForTest(targets[sel]);
  }

  size_t num_threads = 0;  // sequential runner inside the library
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  // Subscribe to preview + basic info + frame/full image so the preview branch
  // in JxlDecoderProcessCodestream is taken (parse_preview is true whenever any
  // of PREVIEW/FRAME/FULL_IMAGE is wanted).
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  if (num_threads) {
    JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                runner.get());
  }

  // Feed the whole input at once, exactly like the reference harness's
  // non-streaming path.  No prefix consumed, no re-encoding.
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  bool have_info = false;

  // Preview output format: fuzzer gets to pick channel count & data type via a
  // couple of carved bytes, but these do NOT touch the main codestream bytes.
  JxlPixelFormat preview_format;
  preview_format.num_channels = (data[0] & 1) ? 4 : 3;
  preview_format.data_type = JXL_TYPE_UINT8;
  preview_format.endianness = JXL_NATIVE_ENDIAN;
  preview_format.align = 0;

  std::vector<uint8_t> preview_buffer;
  std::vector<uint8_t> image_buffer;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // All input already provided and closed; cannot progress.
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // THE H3 ROUTE: request the preview out buffer so the library decodes
      // the preview frame (DecodeFrame is_preview=true) through the render
      // pipeline, driving RenderRect / ProcessRow with preview geometry.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &preview_format,
                                         &buffer_size)) {
        break;
      }
      // Bound the allocation to avoid OOM on absurd declared sizes, but do not
      // clamp the geometry fields that actually drive the crash.
      if (buffer_size == 0 || buffer_size > (size_t{1} << 28)) {
        break;
      }
      preview_buffer.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &preview_format,
                                        preview_buffer.data(),
                                        preview_buffer.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded successfully into our buffer. Touch a byte so the
      // result is observably used (prevents dead-code elimination).
      if (!preview_buffer.empty()) {
        volatile uint8_t sink = preview_buffer[0];
        (void)sink;
      }
      // Continue; also try the full image path below for extra coverage.
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Just continue.
    } else if (status == JXL_DEC_FRAME) {
      // Prepare a full-image out buffer too, so that after the preview path we
      // also exercise the regular frame render pipeline on the same bytes.
      // (This is secondary; the preview path above is the primary H3 route.)
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      JxlPixelFormat fmt = preview_format;
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &fmt, &buffer_size)) {
        break;
      }
      if (buffer_size == 0 || buffer_size > (size_t{1} << 28)) {
        break;
      }
      image_buffer.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &fmt, image_buffer.data(),
                                      image_buffer.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      if (!image_buffer.empty()) {
        volatile uint8_t sink = image_buffer[0];
        (void)sink;
      }
    } else {
      // Unknown / unhandled status: stop to keep per-input work bounded.
      break;
    }
  }

  (void)have_info;
  hwy::SetSupportedTargetsForTest(0);
  return 0;
}