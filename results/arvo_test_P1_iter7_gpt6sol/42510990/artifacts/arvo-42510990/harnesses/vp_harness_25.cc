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

constexpr uint64_t kMaxPixels = 1u << 20;
constexpr size_t kMaxOutputBytes = 32u << 20;

void DecodePixels(const uint8_t* bytes, size_t length, bool float_output,
                  void* runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  JxlPixelFormat format = {3, float_output ? JXL_TYPE_FLOAT : JXL_TYPE_UINT8,
                           JXL_NATIVE_ENDIAN, 0};
  const JxlPixelFormat extra_format = {1, JXL_TYPE_FLOAT, JXL_NATIVE_ENDIAN, 0};
  JxlBasicInfo info = {};
  bool have_info = false;
  std::vector<uint8_t> pixels;
  std::vector<std::vector<uint8_t>> extra_pixels;
  extra_pixels.reserve(4);

  for (unsigned step = 0; step < 64; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !info.xsize || !info.ysize ||
          uint64_t(info.xsize) * info.ysize > kMaxPixels) {
        return;
      }
      have_info = true;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Use the parsed profile to select the float conversion's channel
      // layout, rather than merely querying it without affecting decoding.
      JxlColorEncoding encoding = {};
      if (float_output &&
          JxlDecoderGetColorAsEncodedProfile(
              dec.get(), JXL_COLOR_PROFILE_TARGET_DATA, &encoding) ==
              JXL_DEC_SUCCESS) {
        format.num_channels =
            encoding.color_space == JXL_COLOR_SPACE_GRAY ? 1 : 3;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) return;

      size_t output_size = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &output_size) !=
              JXL_DEC_SUCCESS ||
          output_size > kMaxOutputBytes) {
        return;
      }
      pixels.resize(output_size);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }

      if (float_output) {
        // Extra channels take a separate output-buffer path. Requesting their
        // float planes also exercises orientation handling for those planes.
        const uint32_t count =
            std::min<uint32_t>(info.num_extra_channels, 4);
        for (uint32_t index = 0; index < count; ++index) {
          size_t extra_size = 0;
          if (JxlDecoderExtraChannelBufferSize(
                  dec.get(), &extra_format, &extra_size, index) !=
                  JXL_DEC_SUCCESS ||
              extra_size > kMaxOutputBytes) {
            continue;
          }
          extra_pixels.emplace_back(extra_size);
          if (JxlDecoderSetExtraChannelBuffer(
                  dec.get(), &extra_format, extra_pixels.back().data(),
                  extra_pixels.back().size(), index) != JXL_DEC_SUCCESS) {
            extra_pixels.pop_back();
          }
        }
      }
    } else if (status == JXL_DEC_FULL_IMAGE ||
               status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // The reference target reserves its final four bytes for flags; those
  // bytes are not part of the codestream passed to the decoder.
  if (size < 16 || size > (1u << 18)) return 0;
  const size_t codestream_size = size - 4;

  auto runner = JxlThreadParallelRunnerMake(nullptr, 1);
  if (!runner) return 0;

  // First decode the unmodified codestream through float and extra-channel
  // output. This avoids the U8 writer while exercising orientation conversion.
  DecodePixels(data, codestream_size, true, runner.get());

  // Construct a raw FF 0A codestream. Its dimensions, channel layout, frame
  // and compressed data remain input-controlled. One full-range image-header
  // byte is independently controlled by the reserved fuzz bytes, allowing
  // mutations to explore non-default orientations without changing the
  // unmodified anchor above or below.
  std::vector<uint8_t> variant;
  variant.reserve(codestream_size);
  variant.push_back(0xff);
  variant.push_back(0x0a);
  variant.insert(variant.end(), data + 2, data + codestream_size);
  const size_t header_offset = 6 + (data[codestream_size + 3] & 3);
  variant[header_offset] = data[codestream_size];
  DecodePixels(variant.data(), variant.size(), true, runner.get());

  // Preserve the reference target's direct bytes-to-decoder mapping for the
  // recorded seed. It runs only after the distinct conversion routes above.
  DecodePixels(data, codestream_size, false, runner.get());
  return 0;
}