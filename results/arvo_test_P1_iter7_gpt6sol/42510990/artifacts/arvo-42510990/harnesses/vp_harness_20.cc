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

#include "lib/jxl/base/data_parallel.h"

namespace {

void IgnorePixels(void*, size_t, size_t, size_t, const void*) {}

void Decode(const uint8_t* bytes, size_t length, JxlPixelFormat format,
            bool incremental, size_t first_cut, bool use_callback,
            bool keep_orientation, bool coalescing) {
  // Buffers must outlive the decoder that owns their pointers.
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);

  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  if (!incremental) {
    if (JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) return;
    JxlDecoderCloseInput(dec.get());
  }

  size_t next = 0;
  bool image_installed = false;
  bool preview_installed = false;
  const size_t parts = incremental ? 3 : 1;

  for (size_t part = 0; part < parts; ++part) {
    size_t end = length;
    if (incremental) {
      if (part == 0) end = first_cut;
      if (part == 1) end = length - 1;
      if (end < next) end = next;
      if (JxlDecoderSetInput(dec.get(), bytes + next, end - next) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    }

    for (unsigned step = 0; step < 64; ++step) {
      JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        if (image_installed) return;
        if (use_callback) {
          if (JxlDecoderSetImageOutCallback(dec.get(), &format, IgnorePixels,
                                            nullptr) != JXL_DEC_SUCCESS) {
            return;
          }
        } else {
          size_t needed = 0;
          if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
                  JXL_DEC_SUCCESS ||
              needed > (1u << 25)) {
            return;
          }
          pixels.resize(needed);
          if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                          pixels.size()) != JXL_DEC_SUCCESS) {
            return;
          }
        }
        image_installed = true;
      } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
        if (preview_installed) return;
        size_t needed = 0;
        if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &needed) !=
                JXL_DEC_SUCCESS ||
            needed > (1u << 25)) {
          return;
        }
        preview.resize(needed);
        if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                          preview.size()) != JXL_DEC_SUCCESS) {
          return;
        }
        preview_installed = true;
      } else if (status == JXL_DEC_BASIC_INFO) {
        JxlBasicInfo info;
        if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
            info.xsize == 0 || info.xsize > (1u << 21) ||
            info.ysize > (1u << 21) / info.xsize) {
          return;
        }
      } else if (status == JXL_DEC_NEED_MORE_INPUT) {
        if (incremental) {
          next = end - JxlDecoderReleaseInput(dec.get());
        }
        break;
      } else if (status == JXL_DEC_FULL_IMAGE ||
                 status == JXL_DEC_SUCCESS) {
        return;
      } else if (status == JXL_DEC_ERROR) {
        return;
      } else if (status != JXL_DEC_EXTENSIONS &&
                 status != JXL_DEC_COLOR_ENCODING &&
                 status != JXL_DEC_PREVIEW_IMAGE &&
                 status != JXL_DEC_FRAME && status != JXL_DEC_BOX) {
        return;
      }
    }

    // Exercise nonfinal FrameDecoder::Flush while the codestream is still
    // incomplete and an actual U8 image output buffer has been installed.
    if (incremental && image_installed && end < length) {
      JxlDecoderFlushImage(dec.get());
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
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

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  (void)get_flag(1);  // Original harness's streaming flag.
  (void)get_flag(1);  // JPEG-to-pixels flag.
  const bool callback = get_flag(1) != 0;
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  JxlPixelFormat original_format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16)),
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN)), get_flag(16)};
  (void)get_flag(1);  // Original harness's decode-boxes flag.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  }

  // First take the same codestream through a distinct, sequential RunOnPool
  // entry route. Both the chunk boundary and the incomplete frame contents
  // vary with the seed and its mutations.
  const size_t cut =
      (static_cast<size_t>(data[codestream_size]) |
       (static_cast<size_t>(data[codestream_size + 1]) << 8)) %
      codestream_size;
  const JxlPixelFormat u8_format = {
      static_cast<uint32_t>(alpha ? 4 : 3), JXL_TYPE_UINT8,
      JXL_NATIVE_ENDIAN, 0};

  jxl::RunOnPool(
      nullptr, 0, 1, [](size_t) { return true; },
      [&](uint32_t, size_t) {
        Decode(data, codestream_size, u8_format, true, cut, false,
               keep_orientation, coalescing);
      },
      "EarlyPartialImageFlush");

  // Preserve the reference target's unmodified bytes-to-codestream mapping
  // and its fuzz-flag-derived output format for the final decode.
  Decode(data, codestream_size, original_format, false, 0, callback,
         keep_orientation, coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}