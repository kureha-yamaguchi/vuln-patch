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

constexpr size_t kMaxInput = 1 << 16;
constexpr size_t kMaxOutput = 1 << 25;

bool ReadBasicInfo(const uint8_t* bytes, size_t size, JxlBasicInfo* info) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, size) != JXL_DEC_SUCCESS) {
    return false;
  }
  JxlDecoderCloseInput(dec.get());

  for (int i = 0; i < 8; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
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

bool IsTargetOrientation(const JxlBasicInfo& info) {
  // The public JxlOrientation values for transpose and clockwise 90 degrees.
  const int orientation = static_cast<int>(info.orientation);
  return orientation == 5 || orientation == 6;
}

struct HeaderPatch {
  int orientation_byte = -1;
  uint8_t orientation_mask = 0;
  int dimension_byte = -1;
  uint8_t dimension_mask = 0;
};

// Locate fields by asking the real header parser, rather than assuming that
// variable-length image dimensions place orientation at a fixed byte offset.
HeaderPatch FindHeaderPatch(std::vector<uint8_t>* codestream) {
  HeaderPatch patch;
  JxlBasicInfo info{};
  if (ReadBasicInfo(codestream->data(), codestream->size(), &info) &&
      IsTargetOrientation(info)) {
    patch.orientation_byte = 0;
  } else {
    const size_t end = std::min<size_t>(codestream->size(), 26);
    for (size_t byte = 2; byte < end; ++byte) {
      for (unsigned bit = 0; bit < 8; ++bit) {
        const uint8_t mask = static_cast<uint8_t>(1u << bit);
        (*codestream)[byte] ^= mask;
        const bool found =
            ReadBasicInfo(codestream->data(), codestream->size(), &info) &&
            IsTargetOrientation(info);
        (*codestream)[byte] ^= mask;
        if (found) {
          patch.orientation_byte = static_cast<int>(byte);
          patch.orientation_mask = mask;
          break;
        }
      }
      if (patch.orientation_byte >= 0) break;
    }
  }

  if (patch.orientation_byte < 0) return patch;
  if (patch.orientation_mask)
    (*codestream)[patch.orientation_byte] ^= patch.orientation_mask;

  if (info.xsize == info.ysize) {
    const size_t end = std::min<size_t>(codestream->size(), 12);
    for (size_t byte = 2; byte < end; ++byte) {
      for (unsigned bit = 0; bit < 8; ++bit) {
        const uint8_t mask = static_cast<uint8_t>(1u << bit);
        (*codestream)[byte] ^= mask;
        JxlBasicInfo changed{};
        const bool found =
            ReadBasicInfo(codestream->data(), codestream->size(), &changed) &&
            IsTargetOrientation(changed) &&
            changed.xsize != changed.ysize &&
            static_cast<uint64_t>(changed.xsize) * changed.ysize <=
                (kMaxOutput / 12);
        (*codestream)[byte] ^= mask;
        if (found) {
          patch.dimension_byte = static_cast<int>(byte);
          patch.dimension_mask = mask;
          break;
        }
      }
      if (patch.dimension_byte >= 0) break;
    }
  }

  if (patch.orientation_mask)
    (*codestream)[patch.orientation_byte] ^= patch.orientation_mask;
  return patch;
}

struct DecodedImage {
  JxlBasicInfo info{};
  std::vector<uint8_t> pixels;
};

bool DecodePixels(const std::vector<uint8_t>& codestream, bool keep_orientation,
                  DecodedImage* image) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), codestream.data(), codestream.size()) !=
          JXL_DEC_SUCCESS) {
    return false;
  }
  JxlDecoderCloseInput(dec.get());

  const JxlPixelFormat format = {
      3, JXL_TYPE_FLOAT, static_cast<JxlEndianness>(0), 0};
  bool have_info = false;
  for (int i = 0; i < 32; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &image->info) != JXL_DEC_SUCCESS)
        return false;
      have_info = true;
      if (static_cast<uint64_t>(image->info.xsize) * image->info.ysize >
          kMaxOutput / 12) {
        return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) return false;
      size_t required = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &required) !=
              JXL_DEC_SUCCESS ||
          required == 0 || required > kMaxOutput) {
        return false;
      }
      image->pixels.resize(required);
      if (JxlDecoderSetImageOutBuffer(
              dec.get(), &format, image->pixels.data(), required) !=
          JXL_DEC_SUCCESS) {
        return false;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      return have_info && !image->pixels.empty();
    } else if (status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_SUCCESS) {
      return false;
    }
  }
  return false;
}

void CheckTranspose(const DecodedImage& kept, const DecodedImage& undone) {
  if (kept.info.xsize != undone.info.ysize ||
      kept.info.ysize != undone.info.xsize) {
    return;
  }
  const size_t width = kept.info.xsize;
  const size_t height = kept.info.ysize;
  if (width == 0 || height == 0 || width > kMaxOutput / 12 / height ||
      kept.pixels.size() != width * height * 12 ||
      undone.pixels.size() != width * height * 12) {
    return;
  }

  for (size_t y = 0; y < height; ++y) {
    for (size_t x = 0; x < width; ++x) {
      const uint8_t* source = kept.pixels.data() + (y * width + x) * 12;
      const uint8_t* transposed =
          undone.pixels.data() + (x * height + y) * 12;
      if (memcmp(source, transposed, 12) != 0) {
        fprintf(stderr, "[oracle:transpose] orientation changed a pixel\n");
        abort();
      }
    }
  }
}

// Preserve the reference target's trailing-four-byte option mapping and pass
// the preceding bytes directly to the decoder, without recoding the seed.
void DecodeOriginalMapping(const uint8_t* data, size_t size) {
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  const size_t codestream_size = size - 4;
  size_t used_flag_bits = 0;
  const auto get_flag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = !!get_flag(1);
  const bool grayscale = !!get_flag(1);
  (void)get_flag(1);  // Reference streaming selection.
  (void)get_flag(1);  // Reference JPEG-to-pixels selection.
  (void)get_flag(1);  // Reference callback selection.
  const bool keep_orientation = !!get_flag(1);
  const bool coalescing = !!get_flag(1);
  const JxlDataType type = static_cast<JxlDataType>(
      get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness = static_cast<JxlEndianness>(
      get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Reference box selection.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty())
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  struct ResetTargets {
    ~ResetTargets() { hwy::SetSupportedTargetsForTest(0); }
  } reset_targets;

  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(
          dec.get(), JxlThreadParallelRunner, runner.get()) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), data, codestream_size) !=
          JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  const JxlPixelFormat format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      type, endianness, alignment};
  std::vector<uint8_t> pixels;
  for (int i = 0; i < 32; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info{};
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t required = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &required) !=
              JXL_DEC_SUCCESS ||
          required == 0 || required > kMaxOutput) {
        return;
      }
      pixels.resize(required);
      if (JxlDecoderSetImageOutBuffer(
              dec.get(), &format, pixels.data(), required) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_SUCCESS) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > kMaxInput + 4) return 0;
  const size_t codestream_size = size - 4;

  // This public signature check determines whether the original raw input
  // can supply the modular frame for the orientation variant.
  if (JxlSignatureCheck(data, codestream_size) != JXL_SIG_INVALID) {
    std::vector<uint8_t> variant;
    variant.reserve(codestream_size);
    variant.push_back(0xff);
    variant.push_back(0x0a);
    variant.insert(variant.end(), data + 2, data + codestream_size);

    // These unbounded input bytes occupy the encoded size/header fields;
    // the remaining frame and channel data are likewise copied unchanged.
    variant[2] = data[2];
    variant[3] = data[3];
    variant[4] = data[4];

    static bool patch_searched = false;
    static HeaderPatch patch;
    if (!patch_searched) {
      patch = FindHeaderPatch(&variant);
      patch_searched = true;
    }

    if (patch.orientation_byte >= 0 &&
        static_cast<size_t>(patch.orientation_byte) < variant.size()) {
      if (patch.orientation_mask)
        variant[patch.orientation_byte] ^= patch.orientation_mask;

      std::vector<uint8_t> oriented_square = variant;
      if (patch.dimension_byte >= 0 &&
          static_cast<size_t>(patch.dimension_byte) < variant.size()) {
        variant[patch.dimension_byte] ^= patch.dimension_mask;
      }

      DecodedImage undone;
      bool decoded = DecodePixels(variant, false, &undone);
      if (!decoded && patch.dimension_byte >= 0) {
        variant.swap(oriented_square);
        decoded = DecodePixels(variant, false, &undone);
      }

      if (decoded && static_cast<int>(undone.info.orientation) == 5) {
        DecodedImage kept;
        if (DecodePixels(variant, true, &kept))
          CheckTranspose(kept, undone);
      }
    }
  }

  DecodeOriginalMapping(data, size);
  return 0;
}