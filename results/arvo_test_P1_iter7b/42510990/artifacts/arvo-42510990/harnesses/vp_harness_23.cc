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

// Drive the JPEG XL decoder through the HDR / tone-mapping route:
// by requesting a desired intensity target and a non-matching output color
// profile, the render pipeline inserts tone-mapping / gamut-mapping stages
// (jxl::HlgOOTF, ToneMapFrame, GamutMapFrame) which call RunOnPool -- a
// region call-graph branch no accepted harness exercises. We still keep the
// reference harness's byte-to-API mapping for the main input so the recorded
// PoC drives the same modular decode -> FinalizeDecoding -> RenderRect path.

namespace {

// Keep the reference harness's flag-carving convention: last 4 bytes are flags.
struct FlagReader {
  uint32_t flags;
  size_t used_flag_bits;
  FlagReader(const uint8_t* data, size_t size) : flags(0), used_flag_bits(0) {
    if (size >= 4) memcpy(&flags, data + size - 4, 4);
  }
  uint32_t getFlag(size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) used_flag_bits = 0;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve flags from the tail exactly like the reference harness does, then
  // treat the leading bytes as the codestream payload. This preserves the
  // byte-to-API mapping that makes the recorded PoC a valid seed.
  FlagReader fr(data, size);
  size_t payload_size = size - 4;

  // Controlling fields for THIS route (give the fuzzer the whole range; do not
  // clamp to "safe" values).
  bool get_alpha = !!fr.getFlag(1);
  bool get_grayscale = !!fr.getFlag(1);
  bool keep_orientation = !!fr.getFlag(1);
  bool coalescing = !!fr.getFlag(1);
  uint32_t out_type_sel = fr.getFlag(4);  // choose the output type
  uint32_t endian_sel = fr.getFlag(2);
  uint32_t align_sel = fr.getFlag(16);
  // Desired intensity target: drives the tone-mapping decision. Full range.
  uint32_t intensity_sel = fr.getFlag(4095);
  bool use_srgb_target = !!fr.getFlag(1);

  JxlDataType output_type;
  switch (out_type_sel) {
    case 0: output_type = JXL_TYPE_UINT8; break;
    case 1: output_type = JXL_TYPE_UINT16; break;
    case 2: output_type = JXL_TYPE_FLOAT16; break;
    case 3: output_type = JXL_TYPE_FLOAT; break;
    default: output_type = JXL_TYPE_UINT8; break;
  }
  JxlEndianness output_endianness;
  switch (endian_sel) {
    case 0: output_endianness = JXL_NATIVE_ENDIAN; break;
    case 1: output_endianness = JXL_LITTLE_ENDIAN; break;
    default: output_endianness = JXL_BIG_ENDIAN; break;
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  // NEW ROUTE: ask the decoder to render to an HDR intensity target that
  // differs from the image's, so the render pipeline must build tone-mapping
  // and gamut-mapping stages (the RunOnPool consumers HlgOOTF / ToneMapFrame /
  // GamutMapFrame that no accepted harness reaches). These calls are not made
  // by any accepted harness.
  float desired_intensity = 1.0f + static_cast<float>(intensity_sel);
  JxlDecoderSetDesiredIntensityTarget(dec.get(), desired_intensity);

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, output_type, output_endianness,
                           align_sel};

  // Feed the whole payload at once, exactly like the reference harness's
  // non-streaming branch (same bytes, no prefix consumed on the codestream).
  JxlDecoderSetInput(dec.get(), data, payload_size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  bool set_output_profile = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        break;
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // NEW ROUTE: force a specific output color encoding that differs from
      // the image's, which (together with the intensity target) makes the
      // pipeline insert tone-mapping / gamut-mapping stages.
      JxlColorEncoding target;
      memset(&target, 0, sizeof(target));
      JxlColorEncodingSetToSRGB(&target, get_grayscale);
      if (!use_srgb_target) {
        // Request a linear transfer function so an OOTF / tone map is needed
        // when the source is HLG/PQ.
        target.transfer_function = JXL_TRANSFER_FUNCTION_LINEAR;
      }
      JxlDecoderStatus set_status =
          JxlDecoderSetOutputColorProfile(dec.get(), &target, nullptr, 0);
      if (set_status == JXL_DEC_SUCCESS) {
        set_output_profile = true;
      }
      (void)set_output_profile;
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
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
      // consumed
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader frame_header;
      JxlDecoderGetFrameHeader(dec.get(), &frame_header);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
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
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // One frame fully decoded through the (possibly tone-mapped) pipeline.
      // continue to see if there are more frames
    } else {
      break;
    }
  }

  return 0;
}