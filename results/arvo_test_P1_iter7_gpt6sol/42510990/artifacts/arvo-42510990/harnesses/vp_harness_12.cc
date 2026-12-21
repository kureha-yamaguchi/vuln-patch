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

constexpr size_t kMaxPixels = size_t{1} << 21;
constexpr size_t kMaxOutputBytes = size_t{1} << 24;

bool AllocateImageOutput(JxlDecoder* dec, const JxlPixelFormat& format,
                         std::vector<uint8_t>* output) {
  size_t bytes = 0;
  if (JxlDecoderImageOutBufferSize(dec, &format, &bytes) != JXL_DEC_SUCCESS ||
      bytes > kMaxOutputBytes) {
    return false;
  }
  output->resize(bytes);
  return JxlDecoderSetImageOutBuffer(dec, &format, output->data(),
                                     output->size()) == JXL_DEC_SUCCESS;
}

bool AcceptBasicInfo(JxlDecoder* dec) {
  JxlBasicInfo info;
  if (JxlDecoderGetBasicInfo(dec, &info) != JXL_DEC_SUCCESS ||
      info.ysize == 0 || info.xsize > kMaxPixels / info.ysize) {
    return false;
  }
  return true;
}

// Decode only a prefix. In particular, do not close the input or advance to
// the final frame: the work under test is FlushImage on an incomplete frame.
void FlushPartialStream(const uint8_t* codestream, size_t length,
                        size_t first_visible, size_t last_visible,
                        const JxlPixelFormat& format) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS) {
    return;
  }

  std::vector<uint8_t> output;
  bool output_set = false;
  size_t visible = first_visible;
  size_t consumed = 0;
  if (JxlDecoderSetInput(dec.get(), codestream, visible) != JXL_DEC_SUCCESS) {
    return;
  }

  for (unsigned attempts = 0; attempts < 512; ++attempts) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      if (!AcceptBasicInfo(dec.get())) return;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!AllocateImageOutput(dec.get(), format, &output)) return;
      output_set = true;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (output_set) JxlDecoderFlushImage(dec.get());
      if (visible == last_visible) return;

      const size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > visible - consumed) return;
      consumed = visible - remaining;
      visible = last_visible;
      if (JxlDecoderSetInput(dec.get(), codestream + consumed,
                             visible - consumed) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_FULL_IMAGE) {
      return;
    }
  }
}

void IgnorePixels(void*, size_t, size_t, size_t, const void*) {}

// Preserve the reference target's codestream slice and trailing flag mapping
// for the complete decode of the recorded seed.
void DecodeAnchor(const uint8_t* codestream, size_t length, uint32_t flags) {
  auto get_flag = [&flags](size_t maximum) -> size_t {
    size_t limit = 1;
    while (limit <= maximum) limit <<= 1;
    const size_t result = flags % limit;
    flags /= limit;
    return result % (maximum + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  const bool streaming = get_flag(1) != 0;
  const bool jpeg_to_pixels = get_flag(1) != 0;
  const bool callback = get_flag(1) != 0;
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endian =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t align = get_flag(16);
  const bool decode_boxes = get_flag(1) != 0;
  (void)streaming;
  (void)jpeg_to_pixels;
  (void)decode_boxes;

  const JxlPixelFormat format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      type, endian, align};

  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!runner || !dec ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), codestream, length) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> output;
  std::vector<uint8_t> preview;
  for (unsigned attempts = 0; attempts < 512; ++attempts) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      if (!AcceptBasicInfo(dec.get())) return;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &format, IgnorePixels,
                                          nullptr) != JXL_DEC_SUCCESS) {
          return;
        }
      } else if (!AllocateImageOutput(dec.get(), format, &output)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > kMaxOutputBytes) {
        return;
      }
      preview.resize(bytes);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > (size_t{1} << 20)) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t length = size - 4;

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    // Consume the same flag fields, in the same order, as TestOneInput.
    uint32_t selection_flags = flags;
    auto get_flag = [&selection_flags](size_t maximum) -> size_t {
      size_t limit = 1;
      while (limit <= maximum) limit <<= 1;
      const size_t result = selection_flags % limit;
      selection_flags /= limit;
      return result % (maximum + 1);
    };
    for (unsigned i = 0; i < 7; ++i) get_flag(1);
    get_flag(JXL_TYPE_FLOAT16);
    get_flag(JXL_BIG_ENDIAN);
    get_flag(16);
    get_flag(1);
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  }

  // The seed is already a raw FF 0A codestream. Keep all its header and frame
  // bytes, but fix the signature for mutations exploring the partial route.
  std::vector<uint8_t> partial(data, data + length);
  partial[0] = 0xff;
  partial[1] = 0x0a;

  // The header bytes select the incomplete-frame boundary across its full
  // available range. The original seed leaves a portion of the frame hidden.
  const size_t boundary_field =
      size_t(data[2]) | (size_t(data[3]) << 8);
  const size_t last_visible =
      1 + ((length - 2 - boundary_field % (length - 2)) % (length - 2));
  const size_t first_visible = 1 + size_t(data[4]) % last_visible;
  const JxlPixelFormat partial_format = {
      static_cast<uint32_t>(3 + (flags & 1)), JXL_TYPE_UINT8,
      JXL_NATIVE_ENDIAN, 0};

  FlushPartialStream(partial.data(), partial.size(), first_visible,
                     last_visible, partial_format);

  // Only after the nonfinal flush route, decode the unchanged seed slice.
  DecodeAnchor(data, length, flags);
  hwy::SetSupportedTargetsForTest(0);
  return 0;
}