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

#include "lib/jxl/image.h"

// SuppressXByY is not present in every decoder-only link. A weak reference
// keeps this target linkable against the OSS-Fuzz decoder libraries while
// exercising the plane-processing arm when that implementation is available.
namespace jxl {
namespace HWY_NAMESPACE {
void SuppressXByY(const Plane<float>& in_x, const Plane<float>& in_y,
                  double yw, Plane<float>* out) __attribute__((weak));
}  // namespace HWY_NAMESPACE
}  // namespace jxl

namespace {

void ConsumePixels(void*, size_t, size_t, size_t num_pixels,
                   const void* pixels) {
  if (num_pixels != 0 && pixels != nullptr) {
    (void)*static_cast<const volatile uint8_t*>(pixels);
  }
}

void ExercisePlanes(const uint8_t* data, size_t size) {
  auto* suppress = &jxl::HWY_NAMESPACE::SuppressXByY;
  if (suppress == nullptr || size == 0) return;

  // In particular, 255 is retained as a width: no SIMD-lane rounding is
  // applied to the logical dimensions supplied to the library.
  const size_t width = data[0] == 0 ? 256 : data[0];
  const size_t height = 1 + (data[1 % size] & 7);
  jxl::ImageF in_x(width, height);
  jxl::ImageF in_y(width, height);
  jxl::ImageF out(width, height);

  for (size_t y = 0; y < height; ++y) {
    float* xrow = in_x.Row(y);
    float* yrow = in_y.Row(y);
    for (size_t x = 0; x < width; ++x) {
      const size_t index = (y * width + x) % size;
      xrow[x] = (static_cast<int>(data[index]) - 128) / 64.0f;
      yrow[x] = (static_cast<int>(data[(index + 2) % size]) - 128) / 64.0f;
    }
  }

  const double yw = (1.0 + data[3 % size]) / 128.0;
  suppress(in_x, in_y, yw, &out);
  (void)*static_cast<const volatile float*>(out.ConstRow(0));
}

void DecodeAnchor(const uint8_t* data, size_t size, bool get_alpha,
                  bool get_grayscale, bool use_streaming, bool use_callback,
                  bool keep_orientation, bool coalescing, JxlDataType type,
                  JxlEndianness endianness, size_t alignment,
                  bool render_spotcolors) {
  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !runner) return;

  const int events =
      JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS | JXL_DEC_COLOR_ENCODING |
      JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
      JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX;
  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetRenderSpotcolors(dec.get(), render_spotcolors) !=
          JXL_DEC_SUCCESS) {
    return;
  }

  const JxlPixelFormat format = {
      static_cast<uint32_t>((get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0)),
      type, endianness, alignment};
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;

  // The codestream remains the original data prefix, with only the four
  // trailing reference-harness option bytes removed.
  size_t fed = use_streaming ? std::min<size_t>(size, 32) : size;
  size_t input_start = 0;
  if (JxlDecoderSetInput(dec.get(), data, fed) != JXL_DEC_SUCCESS) return;
  if (fed == size) JxlDecoderCloseInput(dec.get());

  for (unsigned iterations = 0; iterations < 1024; ++iterations) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) return;

    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.xsize == 0 || info.ysize == 0 ||
          static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (use_callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &format, ConsumePixels,
                                          nullptr) != JXL_DEC_SUCCESS) {
          return;
        }
      } else {
        size_t bytes = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
                JXL_DEC_SUCCESS ||
            bytes == 0 || bytes > (1u << 26)) {
          return;
        }
        pixels.resize(bytes);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS) {
          return;
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes == 0 || bytes > (1u << 26)) {
        return;
      }
      preview.resize(bytes);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (fed == size) return;
      const size_t unused = JxlDecoderReleaseInput(dec.get());
      if (unused > fed - input_start) return;
      input_start = fed - unused;
      fed = std::min(size, fed + size_t{64});
      if (JxlDecoderSetInput(dec.get(), data + input_start,
                             fed - input_start) != JXL_DEC_SUCCESS) {
        return;
      }
      if (fed == size) JxlDecoderCloseInput(dec.get());
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;
  size_t used_flag_bits = 0;
  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool get_alpha = getFlag(1) != 0;
  const bool get_grayscale = getFlag(1) != 0;
  const bool use_streaming = getFlag(1) != 0;
  (void)getFlag(1);  // jpeg_to_pixels in the reference harness
  const bool use_callback = getFlag(1) != 0;
  const bool keep_orientation = getFlag(1) != 0;
  const bool coalescing = getFlag(1) != 0;
  const auto type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  const auto endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  const size_t alignment = getFlag(16);
  (void)getFlag(1);  // decode_boxes in the reference harness

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);

  // Exercise the separate float-plane path before the seeded decoder call.
  ExercisePlanes(data, size);

  // The seed's first byte is 0xff, so its existing spot-color setting is
  // retained; mutations can also select the other rendering mode.
  DecodeAnchor(data, codestream_size, get_alpha, get_grayscale, use_streaming,
               use_callback, keep_orientation, coalescing, type, endianness,
               alignment, (data[0] & 1) != 0);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}