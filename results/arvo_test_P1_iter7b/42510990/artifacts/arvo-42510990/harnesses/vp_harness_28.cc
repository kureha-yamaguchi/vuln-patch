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

// Keep the same flag-carving convention as the reference harness so the
// recorded PoC maps onto the same bytes-to-API behaviour.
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

// H3 route: drive the PREVIEW-image decode path. The reference djxl_fuzzer
// subscribes to preview but mostly focuses on the full frame; here we
// prioritise preview decoding (JxlDecoderPreviewOutBufferSize +
// JxlDecoderSetPreviewOutBuffer) so DecodeFrame runs with is_preview=true,
// reaching FinalizeFrame -> Flush -> FinalizeDecoding -> RenderRect ->
// ProcessRow along a different code path than the full-image PoC.
bool DecodePreviewPath(const uint8_t* jxl, size_t size, const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return false;
  }
  // Exercise the keep-orientation / coalescing option branches too.
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Feed all input at once, exactly as the reference harness does for the
  // non-streaming case (same bytes-to-API mapping for the PoC).
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> image_pixels;
  bool preview_out_set = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      return false;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      // Gate on preview existence; this is the branch that makes the library
      // decode the preview frame via DecodeFrame(is_preview=true).
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        return false;
      }
      preview_out_set = true;
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview decoded; keep going so the main frame also runs.
      (void)preview_out_set;
    } else if (status == JXL_DEC_FRAME) {
      // continue
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      image_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, image_pixels.data(),
                                      image_pixels.size())) {
        return false;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // one frame done; keep looping for more frames / completion
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      // Any other status we don't specifically handle: stop.
      return false;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }

  if (size < 4) return 0;

  // Mirror the reference harness's flag-carving: 4 trailing bytes of flags.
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
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.random_seed = flags ^ static_cast<uint32_t>(size);

  // Select the SIMD target the same way the reference harness does, so the
  // PoC (which was shaped under a particular target selection) still exercises
  // the vectorized Load path.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // Drive the preview-decode route with the carved payload. The decoder owns
  // nothing we must free here (buffers are stack/vector-local and outlive the
  // decoder use).
  DecodePreviewPath(data, payload_size, spec);

  hwy::SetSupportedTargetsForTest(0);

  return 0;
}