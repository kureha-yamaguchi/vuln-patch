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

struct BitWriter {
  std::vector<uint8_t> bytes;
  size_t bits = 0;

  void Put(uint32_t value, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
      if ((bits & 7) == 0) bytes.push_back(0);
      bytes.back() |= static_cast<uint8_t>(((value >> i) & 1u) << (bits & 7));
      ++bits;
    }
  }
};

// The seed's raw codestream starts with an eight-bit image-size header after
// FF 0A. Replace that header, preserving the following codestream bit-for-bit.
// Both dimensions cross a 256-pixel group boundary; their edge widths remain
// controlled by input bytes rather than being rounded to a group size.
std::vector<uint8_t> MakeEdgeGroupCodestream(const uint8_t* data,
                                             size_t codestream_size) {
  const uint32_t width = 257u + data[3] + (uint32_t(data[4]) << 8);
  const uint32_t height = 257u + data[5];

  BitWriter writer;
  writer.Put(0xff, 8);
  writer.Put(0x0a, 8);
  writer.Put(0, 1);             // Non-div8 image dimensions.
  writer.Put(3, 2);             // 18-bit height.
  writer.Put(height - 1, 18);
  writer.Put(0, 3);             // Explicit width, not an aspect ratio.
  writer.Put(3, 2);             // 18-bit width.
  writer.Put(width - 1, 18);

  for (size_t bit = 8; bit < (codestream_size - 2) * 8; ++bit) {
    writer.Put((data[2 + bit / 8] >> (bit & 7)) & 1u, 1);
  }
  return writer.bytes;
}

void InspectColorEncoding(const uint8_t* input, size_t input_size) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetInput(dec.get(), input, input_size) != JXL_DEC_SUCCESS)
    return;
  JxlDecoderCloseInput(dec.get());

  for (unsigned i = 0; i < 8; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_COLOR_ENCODING) {
      // Exercise the parsed color-profile route before either pixel decode.
      JxlColorEncoding encoding;
      (void)JxlDecoderGetColorAsEncodedProfile(
          dec.get(), JXL_COLOR_PROFILE_TARGET_ORIGINAL, &encoding);
      return;
    }
    if (status != JXL_DEC_BASIC_INFO) return;
  }
}

void DecodePixels(const uint8_t* input, size_t input_size,
                  const JxlPixelFormat& format, bool keep_orientation,
                  bool coalescing) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), input, input_size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  for (unsigned i = 0; i < 32; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          uint64_t(info.xsize) * info.ysize > (1u << 21)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t required = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &required) !=
              JXL_DEC_SUCCESS ||
          required > (1u << 24)) {
        return;
      }
      pixels.resize(required);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status != JXL_DEC_FULL_IMAGE) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12 || size > 4096 || data[0] != 0xff || data[1] != 0x0a)
    return 0;

  const size_t codestream_size = size - 4;
  uint32_t flags;
  memcpy(&flags, data + codestream_size, sizeof(flags));

  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = !!get_flag(1);
  const bool grayscale = !!get_flag(1);
  (void)get_flag(1);  // Reference harness: streaming.
  (void)get_flag(1);  // Reference harness: JPEG-to-pixels.
  (void)get_flag(1);  // Reference harness: output callback.
  const bool keep_orientation = !!get_flag(1);
  const bool coalescing = !!get_flag(1);
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Reference harness: box output.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty())
    hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  // This call uses the exact seed bytes and length used by TestOneInput,
  // before any generated-header experiment can make them unrecognizable.
  InspectColorEncoding(data, codestream_size);

  const std::vector<uint8_t> edge =
      MakeEdgeGroupCodestream(data, codestream_size);
  const JxlPixelFormat u8 = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  DecodePixels(edge.data(), edge.size(), u8, false, true);

  // Preserve the reference harness's bytes-to-decoder mapping for the PoC.
  const JxlPixelFormat anchor = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      type, endianness, alignment};
  DecodePixels(data, codestream_size, anchor, keep_orientation, coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}