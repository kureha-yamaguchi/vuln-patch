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

namespace {

// Replicate the reference harness's flag-carving so the recorded PoC maps to
// the API exactly the same way, but drive the decoder along the full-image
// render-pipeline path (H5: LowMemoryRenderPipeline::RenderRect) while also
// exercising an incremental Flush route not taken by the accepted harnesses.
struct Spec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  bool use_callback;
  uint32_t random_seed;
};

int external_sink = 0;

void DecodeCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                    const void* pixels) {
  (void)x;
  (void)y;
  if (num_pixels && pixels) {
    external_sink ^= *static_cast<const uint8_t*>(pixels);
  }
}

// Drive one full decode into the render pipeline (RenderRect/ProcessRow),
// optionally flushing partway to exercise the early-Flush path.
void RunDecode(const uint8_t* jxl, size_t size, const Spec& spec,
               bool do_flush) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  bool flushed = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // preview decoded; continue
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      JxlDecoderGetFrameHeader(dec.get(), &fh);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec.get(), &format, DecodeCallback,
                                          nullptr)) {
          break;
        }
      } else {
        size_t buffer_size;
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
      // Exercise the early-Flush / progressive render path (drives
      // FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
      // RenderRect/ProcessRow before the frame is fully decoded).
      if (do_flush && !flushed) {
        flushed = true;
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      if (!pixels.empty()) {
        external_sink ^= pixels[0];
      }
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool once = []() {
    // nothing global required; keep placeholder for one-time init
    return true;
  }();
  (void)once;

  // Exact reference-harness byte split: last 4 bytes are flags, size -= 4.
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;

  auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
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

  Spec spec;
  spec.random_seed = flags ^ static_cast<uint32_t>(payload_size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  // Skip use_streaming / jpeg_to_pixels positions to stay aligned with
  // reference flag consumption ordering as closely as matters for the PoC.
  (void)getFlag(1);  // use_streaming (we always set input at once)
  (void)getFlag(1);  // jpeg_to_pixels
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  (void)getFlag(1);  // decode_boxes

  // Select the SIMD target the same way the reference harness does, so the
  // SSE4 render-pipeline stage (where ProcessRow/Load live) is actually used.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // Primary route: full-image decode driving RenderRect/ProcessRow, with an
  // intermediate FlushImage to also hit the progressive/early-Flush path
  // (H5 geometry assumption in LowMemoryRenderPipeline::RenderRect).
  RunDecode(data, payload_size, spec, /*do_flush=*/true);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}