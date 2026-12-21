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
constexpr size_t kMaxOutputBytes = 1u << 25;

bool FitsPixelBudget(const JxlBasicInfo& info) {
  return info.xsize != 0 && info.ysize != 0 &&
         info.ysize <= kMaxPixels &&
         info.xsize <= kMaxPixels / info.ysize;
}

bool ReadBasicInfo(const uint8_t* bytes, size_t size, JxlBasicInfo* info) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), true) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, size) != JXL_DEC_SUCCESS) {
    return false;
  }
  JxlDecoderCloseInput(dec.get());

  for (int i = 0; i < 4; ++i) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      return JxlDecoderGetBasicInfo(dec.get(), info) == JXL_DEC_SUCCESS;
    }
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT ||
        status == JXL_DEC_SUCCESS) {
      break;
    }
  }
  return false;
}

bool DecodeToBuffer(const uint8_t* bytes, size_t size,
                    const JxlPixelFormat& format, bool keep_orientation,
                    bool require_transpose_or_rotation, bool coalescing) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, size) != JXL_DEC_SUCCESS) {
    return false;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  for (int i = 0; i < 32; ++i) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info = {};
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !FitsPixelBudget(info)) {
        return false;
      }
      if (require_transpose_or_rotation &&
          (info.xsize == info.ysize ||
           (static_cast<unsigned>(info.orientation) != 5 &&
            static_cast<unsigned>(info.orientation) != 6))) {
        return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t needed = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed > kMaxOutputBytes) {
        return false;
      }
      pixels.resize(needed);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return false;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      return true;
    } else if (status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_SUCCESS) {
      return false;
    }
  }
  return false;
}

void FlipBit(std::vector<uint8_t>* bytes, size_t bit) {
  (*bytes)[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
}

struct HeaderEdits {
  bool found = false;
  size_t dimension_bit = SIZE_MAX;
  std::vector<size_t> orientation_bits;
};

// Find edits to the fuzzed codestream header, rather than embedding the PoC
// header or assuming that every size-header encoding puts orientation at the
// same byte offset. This runs once, on the supplied seed.
HeaderEdits FindHeaderEdits(const std::vector<uint8_t>& codestream) {
  HeaderEdits result;
  JxlBasicInfo original = {};
  if (!ReadBasicInfo(codestream.data(), codestream.size(), &original)) {
    return result;
  }

  std::vector<uint8_t> base = codestream;
  JxlBasicInfo dimensions = original;
  const size_t limit = std::min<size_t>(base.size() * 8, 160);

  if (dimensions.xsize == dimensions.ysize) {
    for (size_t bit = 16; bit < std::min<size_t>(limit, 72); ++bit) {
      FlipBit(&base, bit);
      JxlBasicInfo candidate = {};
      if (ReadBasicInfo(base.data(), base.size(), &candidate) &&
          candidate.xsize != candidate.ysize &&
          FitsPixelBudget(candidate)) {
        result.dimension_bit = bit;
        dimensions = candidate;
        break;
      }
      FlipBit(&base, bit);
    }
    if (result.dimension_bit == SIZE_MAX) return result;
  }

  const JxlPixelFormat float_rgb = {3, JXL_TYPE_FLOAT, JXL_NATIVE_ENDIAN, 0};
  auto try_edits = [&](const std::vector<size_t>& bits) {
    std::vector<uint8_t> candidate = base;
    for (size_t bit : bits) FlipBit(&candidate, bit);

    JxlBasicInfo info = {};
    if (!ReadBasicInfo(candidate.data(), candidate.size(), &info) ||
        info.xsize != dimensions.xsize ||
        info.ysize != dimensions.ysize ||
        (static_cast<unsigned>(info.orientation) != 5 &&
         static_cast<unsigned>(info.orientation) != 6) ||
        !FitsPixelBudget(info)) {
      return false;
    }

    // A parsable header alone is insufficient: the changed frame must reach
    // pixel conversion, where UndoOrientation copies the decoded rows.
    if (!DecodeToBuffer(candidate.data(), candidate.size(), float_rgb,
                        false, true, true)) {
      return false;
    }
    result.found = true;
    result.orientation_bits = bits;
    return true;
  };

  if (try_edits({})) return result;

  for (size_t bit = 16; bit < limit; ++bit) {
    if (try_edits({bit})) return result;
  }
  for (size_t bit = 16; bit < limit; ++bit) {
    for (size_t distance = 1; distance <= 3 && bit + distance < limit;
         ++distance) {
      if (try_edits({bit, bit + distance})) return result;
    }
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > (1u << 20)) return 0;

  // Preserve the reference target's main-input mapping: its final four bytes
  // are flags, and the preceding bytes are passed directly as the codestream.
  const size_t codestream_size = size - 4;

  // Raw FF 0A dialect. Dimensions, channel layout, and compressed frame data
  // remain fuzz-controlled; only the signature and the discovered header
  // edits are fixed for this orientation variant.
  std::vector<uint8_t> oriented(data, data + codestream_size);
  oriented[0] = 0xff;
  oriented[1] = 0x0a;

  static const HeaderEdits edits = FindHeaderEdits(oriented);
  if (edits.found) {
    if (edits.dimension_bit != SIZE_MAX &&
        edits.dimension_bit < oriented.size() * 8) {
      FlipBit(&oriented, edits.dimension_bit);
    }
    for (size_t bit : edits.orientation_bits) {
      if (bit < oriented.size() * 8) FlipBit(&oriented, bit);
    }

    // FLOAT output avoids the U8 fast writer in the recorded stack. With
    // keep_orientation=false, successful pixel conversion must instead undo
    // the non-square image's transpose or 90-degree orientation.
    const JxlPixelFormat float_rgb = {3, JXL_TYPE_FLOAT, JXL_NATIVE_ENDIAN, 0};
    DecodeToBuffer(oriented.data(), oriented.size(), float_rgb, false, true,
                   true);
  }

  // Retain an anchored decode of precisely the reference codestream bytes.
  uint32_t flags = 0;
  memcpy(&flags, data + codestream_size, sizeof(flags));
  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t value = flags % limit;
    flags /= limit;
    return static_cast<size_t>(value) % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  get_flag(1);  // Reference streaming selector.
  get_flag(1);  // Reference JPEG-to-pixels selector.
  get_flag(1);  // Reference callback selector.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type =
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);

  const JxlPixelFormat anchored_format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      type, endianness, alignment};
  DecodeToBuffer(data, codestream_size, anchored_format, keep_orientation,
                 false, coalescing);
  return 0;
}