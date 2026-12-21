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

#include "hwy/highway.h"
#include "lib/jxl/image.h"

// SuppressXByY is defined in butteraugli.cc for Highway's static target.
namespace jxl {
namespace HWY_NAMESPACE {
void SuppressXByY(const ImageF& in_x, const ImageF& in_y, double yw,
                  ImageF* out);
}
}

namespace {

volatile float plane_sink;
volatile uint8_t pixel_sink;

void TestPlanes(const uint8_t* data, size_t size) {
  // Exercise every byte-selected width, including widths one short of a SIMD
  // multiple. Zero selects 256 rather than an empty plane.
  const size_t width = data[0] ? data[0] : 256;
  const size_t height = 1 + (data[1] & 3);
  const double yw = 0.01 + (static_cast<unsigned>(data[2]) |
                            (static_cast<unsigned>(data[3]) << 8)) /
                               8192.0;

  jxl::ImageF in_x(width, height);
  jxl::ImageF in_y(width, height);
  jxl::ImageF out(width, height);
  const size_t payload_size = size - 4;

  for (size_t y = 0; y < height; ++y) {
    float* x_row = in_x.Row(y);
    float* y_row = in_y.Row(y);
    for (size_t x = 0; x < width; ++x) {
      x_row[x] = (static_cast<int>(
                      data[4 + (3 * x + 7 * y) % payload_size]) -
                  128) *
                 (1.0f / 32.0f);
      y_row[x] = (static_cast<int>(
                      data[4 + (5 * x + 11 * y + 1) % payload_size]) -
                  128) *
                 (1.0f / 64.0f);
    }
  }

  jxl::HWY_STATIC_DISPATCH(SuppressXByY)(in_x, in_y, yw, &out);
  plane_sink = out.ConstRow(height - 1)[width - 1];
}

void ImageCallback(void*, size_t, size_t, size_t num_pixels,
                   const void* pixels) {
  if (num_pixels && pixels) {
    pixel_sink = static_cast<const uint8_t*>(pixels)[0];
  }
}

void TestOneInput(const uint8_t* data, size_t size) {
  // Preserve the reference target's codestream/flag split: the final four
  // bytes select decoder options and are not passed as codestream input.
  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  size -= 4;

  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = get_flag(1);
  const bool grayscale = get_flag(1);
  const bool streaming = get_flag(1);
  const bool jpeg_to_pixels = get_flag(1);
  const bool callback = get_flag(1);
  const bool keep_orientation = get_flag(1);
  const bool coalescing = get_flag(1);
  const JxlDataType output_type =
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  const bool decode_boxes = get_flag(1);
  (void)streaming;
  (void)jpeg_to_pixels;
  (void)decode_boxes;

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  }

  const size_t workers = std::min<size_t>(
      2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, workers);
  auto dec = JxlDecoderMake(nullptr);
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;

  if (dec &&
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) ==
          JXL_DEC_SUCCESS &&
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) == JXL_DEC_SUCCESS &&
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) ==
          JXL_DEC_SUCCESS &&
      JxlDecoderSetCoalescing(dec.get(), coalescing) == JXL_DEC_SUCCESS) {
    const JxlPixelFormat format = {
        static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
        output_type, endianness, alignment};

    JxlDecoderSetInput(dec.get(), data, size);
    JxlDecoderCloseInput(dec.get());

    for (unsigned attempt = 0; attempt < 1024; ++attempt) {
      const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_BASIC_INFO) {
        JxlBasicInfo info = {};
        if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
            static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
          break;
        }
      } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
        size_t bytes = 0;
        if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
                JXL_DEC_SUCCESS ||
            bytes > (1u << 25)) {
          break;
        }
        preview.resize(bytes);
        if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                          preview.size()) != JXL_DEC_SUCCESS) {
          break;
        }
      } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        if (callback) {
          if (JxlDecoderSetImageOutCallback(dec.get(), &format, ImageCallback,
                                            nullptr) != JXL_DEC_SUCCESS) {
            break;
          }
        } else {
          size_t bytes = 0;
          if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
                  JXL_DEC_SUCCESS ||
              bytes > (1u << 25)) {
            break;
          }
          pixels.resize(bytes);
          if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                          pixels.size()) != JXL_DEC_SUCCESS) {
            break;
          }
        }
      } else if (status == JXL_DEC_SUCCESS ||
                 status == JXL_DEC_NEED_MORE_INPUT ||
                 status == JXL_DEC_ERROR) {
        break;
      }
    }
  }

  hwy::SetSupportedTargetsForTest(0);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Do the independent SIMD-plane route first: the anchored decoder call can
  // still reproduce the recorded crash before any later work would run.
  TestPlanes(data, size);
  TestOneInput(data, size);
  return 0;
}