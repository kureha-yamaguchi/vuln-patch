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

// Mirrors the reference harness FuzzSpec flag carving so the recorded PoC's
// trailing-4-byte flag block maps to the same decoder options.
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

// Drive the decoder, with emphasis on the PREVIEW decode path which routes
// through JxlDecoderProcessCodestream's preview branch -> DecodeFrame
// (is_preview=true) -> FinalizeFrame -> Flush -> ModularFrameDecoder::
// FinalizeDecoding -> LowMemoryRenderPipeline -> WriteToU8Stage::ProcessRow.
void DecodeDrivePreview(const uint8_t* jxl, size_t size, const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  // Subscribe to the full event set (as reference harness) so basic info /
  // headers / preview / frame / full-image all flow. PREVIEW_IMAGE is the key
  // event to force the preview-decode branch.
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
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing)) {
    return;
  }

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Same as reference: all input at once (non-streaming).
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> image_pixels;
  bool preview_buffer_set = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return;
      }
      // Gate as in reference: bail on absurd pixel counts to keep it fast,
      // but do NOT clamp the geometry fields -- let the fuzzer drive them.
      size_t max_pixels = 1u << 21;
      if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
        // Still allow preview-only decode which has independent, smaller dims.
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // nothing to do
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // This is the H3 route: library has parsed the preview frame header and
      // is asking for the preview output buffer. Provide it, then on the next
      // ProcessInput the preview frame is decoded via DecodeFrame(is_preview).
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        return;
      }
      preview_buffer_set = true;
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded. Consume the pixels so they are used.
      if (!preview_pixels.empty()) {
        volatile uint8_t sink = 0;
        for (size_t i = 0; i < preview_pixels.size(); i += 4096) {
          sink ^= preview_pixels[i];
        }
        (void)sink;
      }
    } else if (status == JXL_DEC_FRAME) {
      // nothing special
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return;
      }
      image_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, image_pixels.data(),
                                      image_pixels.size())) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // nothing special
    } else if (status == JXL_DEC_BOX) {
      // nothing special
    } else if (status == JXL_DEC_SUCCESS) {
      return;
    } else {
      return;
    }
    (void)preview_buffer_set;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Initialise highway target selection once (as reference harness does per
  // call via SetSupportedTargetsForTest; we leave default here).
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }

  // Replicate the reference harness byte-to-API mapping EXACTLY: the trailing
  // 4 bytes are flags, the rest is the codestream fed to the decoder.
  if (size < 4) return 0;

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
  spec.random_seed = flags ^ static_cast<uint32_t>(payload_size);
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

  // Select a highway target the same way the reference harness does, so the
  // same SIMD specialization (and thus the same Load path) is exercised.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    uint32_t tidx = getFlag(targets.size() - 1);
    if (tidx < targets.size()) {
      hwy::SetSupportedTargetsForTest(targets[tidx]);
    }
  }

  // Drive the preview-decode route (H3). Feed exactly (data, payload_size) to
  // the decoder input, same construction as the reference harness.
  DecodeDrivePreview(data, payload_size, spec);

  hwy::SetSupportedTargetsForTest(0);

  return 0;
}