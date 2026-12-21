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

void DecodeToBuffer(const uint8_t* input, size_t input_size,
                    const JxlPixelFormat& format, bool keep_orientation,
                    bool coalescing) {
  // Declare buffers before the decoder: its output pointers remain valid
  // until the decoder is destroyed.
  std::vector<std::vector<uint8_t>> buffers;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  static auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  if (JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), input, input_size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  for (unsigned events = 0; events < 64; ++events) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.xsize == 0 || info.ysize == 0 ||
          uint64_t(info.xsize) * info.ysize > (1u << 21)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bytes = 0;
      if (buffers.size() == 2 ||
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes == 0 || bytes > (1u << 24)) {
        return;
      }
      buffers.emplace_back(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                      buffers.back().data(), bytes) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FRAME || status == JXL_DEC_FULL_IMAGE) {
      continue;
    } else {
      return;
    }
  }
}

// Preserve the input's encoded image-header suffix and frame data, but
// replace the image-size fields. The explicit width and height each span
// 257..512, producing narrow right and bottom groups for the usual 256-pixel
// group dimension.
std::vector<uint8_t> MakeEdgeGroupCodestream(const uint8_t* input,
                                             size_t input_size) {
  std::vector<uint8_t> result;
  result.reserve(input_size + 4);
  size_t written_bits = 0;
  const auto put = [&](uint32_t value, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
      if ((written_bits & 7) == 0) result.push_back(0);
      result.back() |= uint8_t(((value >> i) & 1u) << (written_bits & 7));
      ++written_bits;
    }
  };

  put(0xff, 8);
  put(0x0a, 8);
  put(0, 1);  // Image size is not divided by eight.
  put(0, 2);  // Nine-bit height.
  put(256u + input[3], 9);
  put(0, 3);  // Explicit width, rather than a fixed aspect ratio.
  put(0, 2);  // Nine-bit width.
  put(256u + input[2], 9);

  // Bit 31 is the first bit following the original seed's square-image
  // size header. Retain that bit and every subsequent codestream bit.
  for (size_t bit = 31; bit < input_size * 8; ++bit) {
    put((input[bit / 8] >> (bit & 7)) & 1u, 1);
  }
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > (1u << 17)) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  // Match TestOneInput's trailing-flags mapping for the original codestream.
  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  get_flag(1);  // Reference streaming selection.
  get_flag(1);  // Reference JPEG-to-pixels selection.
  get_flag(1);  // Reference callback selection.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endian =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t align = get_flag(16);
  get_flag(1);  // Reference box selection.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  const JxlPixelFormat reference_format = {
      uint32_t((grayscale ? 1 : 3) + (alpha ? 1 : 0)), type, endian, align};
  DecodeToBuffer(data, codestream_size, reference_format, keep_orientation,
                 coalescing);

  // Exercise the same unmodified bytes through the requested U8 writer.
  const JxlPixelFormat u8_format = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  DecodeToBuffer(data, codestream_size, u8_format, keep_orientation,
                 coalescing);

  // Then vary both edge-group extents while retaining fuzz-controlled
  // channel metadata and compressed frame data.
  const std::vector<uint8_t> edge =
      MakeEdgeGroupCodestream(data, codestream_size);
  DecodeToBuffer(edge.data(), edge.size(), u8_format, keep_orientation,
                 coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}