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

constexpr size_t kMaxPixels = 1u << 21;
constexpr size_t kMaxOutputBytes = 32u << 20;

bool RotatedNonSquareHeader(const uint8_t* bytes, size_t length) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSetKeepOrientation(dec.get(), true) != JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) {
    return false;
  }
  JxlDecoderCloseInput(dec.get());

  for (unsigned step = 0; step < 8; ++step) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info = {};
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS)
        return false;
      const unsigned orientation = static_cast<unsigned>(info.orientation);
      return info.xsize != info.ysize && orientation >= 5 &&
             orientation <= 8 && info.xsize != 0 && info.ysize != 0 &&
             uint64_t(info.xsize) * info.ysize <= kMaxPixels;
    }
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT ||
        status == JXL_DEC_SUCCESS) {
      break;
    }
  }
  return false;
}

void DecodePixels(const uint8_t* bytes, size_t length, JxlPixelFormat format,
                  bool keep_orientation, bool coalescing,
                  bool inspect_color_profile) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  bool dimensions_ok = false;
  for (unsigned step = 0; step < 64; ++step) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info = {};
      dimensions_ok =
          JxlDecoderGetBasicInfo(dec.get(), &info) == JXL_DEC_SUCCESS &&
          info.xsize != 0 && info.ysize != 0 &&
          uint64_t(info.xsize) * info.ysize <= kMaxPixels;
      if (!dimensions_ok) return;
    } else if (status == JXL_DEC_COLOR_ENCODING && inspect_color_profile) {
      // Exercise the encoded-profile route before requesting oriented pixels.
      // Feeding the reported data profile back into the decoder also makes
      // this query affect the subsequent conversion rather than merely read
      // metadata.
      JxlColorEncoding encoding = {};
      if (JxlDecoderGetColorAsEncodedProfile(
              dec.get(), JXL_COLOR_PROFILE_TARGET_DATA, &encoding) ==
          JXL_DEC_SUCCESS) {
        JxlDecoderSetPreferredColorProfile(dec.get(), &encoding);
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!dimensions_ok) return;
      size_t required = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &required) !=
              JXL_DEC_SUCCESS ||
          required == 0 || required > kMaxOutputBytes) {
        return;
      }
      pixels.resize(required);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 24 || size > (1u << 16)) return 0;

  // Preserve the reference target's mapping: its final four bytes are flags,
  // and the preceding bytes are passed to the decoder without re-encoding.
  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  // Float output bypasses the already-covered U8 writer. Build a raw
  // codestream with fixed signature bytes and fuzz-controlled header, frame,
  // and channel data, then request orientation correction during decoding.
  std::vector<uint8_t> variant;
  variant.reserve(codestream_size);
  variant.push_back(0xff);
  variant.push_back(0x0a);
  variant.insert(variant.end(), data + 2, data + codestream_size);

  const JxlPixelFormat float_format = {3, JXL_TYPE_FLOAT, JXL_NATIVE_ENDIAN, 0};
  DecodePixels(variant.data(), variant.size(), float_format,
               /*keep_orientation=*/false, /*coalescing=*/true,
               /*inspect_color_profile=*/true);

  // Mutate fuzz-selected image-header bits while retaining the compressed
  // frame. Only decode candidates whose parsed header actually requests a
  // transpose or quarter-turn of a non-square image.
  for (unsigned attempt = 0; attempt < 8; ++attempt) {
    const size_t byte_index = 4 + ((flags + 7 * attempt) % 12);
    if (byte_index >= variant.size()) break;
    const unsigned bit = (flags >> ((attempt % 4) * 8)) & 7;
    variant[byte_index] ^= static_cast<uint8_t>(1u << bit);
    if (RotatedNonSquareHeader(variant.data(), variant.size())) {
      DecodePixels(variant.data(), variant.size(), float_format,
                   /*keep_orientation=*/false, /*coalescing=*/true,
                   /*inspect_color_profile=*/true);
      variant[byte_index] ^= static_cast<uint8_t>(1u << bit);
      break;
    }
    variant[byte_index] ^= static_cast<uint8_t>(1u << bit);
  }

  // Retain the original seed's bytes-to-decoder mapping after the distinct
  // float/orientation route has run.
  uint32_t remaining = flags;
  const auto get_flag = [&remaining](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = remaining % limit;
    remaining /= limit;
    return result % (max_value + 1);
  };
  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  (void)get_flag(1);  // Reference streaming choice.
  (void)get_flag(1);  // Reference JPEG-to-pixels choice.
  (void)get_flag(1);  // Reference callback choice; use a pixel buffer here.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endian =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Reference box choice.

  const JxlPixelFormat original_format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)), type,
      endian, alignment};
  DecodePixels(data, codestream_size, original_format, keep_orientation,
               coalescing, /*inspect_color_profile=*/false);
  return 0;
}