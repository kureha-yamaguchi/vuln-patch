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

struct Options {
  bool alpha;
  bool grayscale;
  bool use_callback;
  bool keep_orientation;
  bool coalescing;
  JxlDataType output_type;
  JxlEndianness endianness;
  size_t align;
};

void IgnorePixels(void*, size_t, size_t, size_t, const void*) {}

void Decode(const uint8_t* bytes, size_t length, const Options& options,
            bool early_flush) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  const int events = JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                     JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                     JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                     JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX;
  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), options.coalescing) !=
          JXL_DEC_SUCCESS) {
    return;
  }

  const uint32_t channels =
      (options.grayscale ? 1u : 3u) + (options.alpha ? 1u : 0u);
  const JxlPixelFormat format = {channels, options.output_type,
                                 options.endianness, options.align};
  const JxlPixelFormat extra_format = {1, options.output_type,
                                       options.endianness, options.align};

  std::vector<uint8_t> pixels, preview, extra_pixels;
  JxlBasicInfo info = {};
  bool have_output = false;
  size_t offered = early_flush ? std::max<size_t>(8, length * 2 / 3) : length;
  if (offered > length) offered = length;
  size_t consumed = 0;
  if (JxlDecoderSetInput(dec.get(), bytes, offered) != JXL_DEC_SUCCESS) return;
  if (!early_flush) JxlDecoderCloseInput(dec.get());

  for (unsigned step = 0; step < 128; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.ysize == 0 || info.xsize > (1u << 21) / info.ysize) {
        return;
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t needed = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed > (1u << 26)) {
        return;
      }
      preview.resize(needed);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (options.use_callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &format, IgnorePixels,
                                          nullptr) != JXL_DEC_SUCCESS) {
          return;
        }
      } else {
        size_t needed = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
                JXL_DEC_SUCCESS ||
            needed > (1u << 26)) {
          return;
        }
        pixels.resize(needed);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS) {
          return;
        }
      }
      have_output = true;

      // Request the alpha/extra-channel output separately, so an early
      // modular render must also account for that channel's row layout.
      if (info.num_extra_channels != 0) {
        size_t needed = 0;
        if (JxlDecoderExtraChannelBufferSize(dec.get(), &extra_format, &needed,
                                             0) == JXL_DEC_SUCCESS &&
            needed <= (1u << 26)) {
          extra_pixels.resize(needed);
          JxlDecoderSetExtraChannelBuffer(dec.get(), &extra_format,
                                          extra_pixels.data(),
                                          extra_pixels.size(), 0);
        }
      }
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!early_flush) return;

      if (have_output) {
        // This is deliberately before the final codestream bytes arrive:
        // FlushImage can reach FinalizeDecoding with inplace == false.
        JxlDecoderFlushImage(dec.get());
      }

      const size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > offered) return;
      consumed = offered - remaining;
      const size_t limit = std::max<size_t>(8, length * 7 / 8);
      if (offered >= limit || offered >= length) return;
      offered = std::min(length, limit);
      if (JxlDecoderSetInput(dec.get(), bytes + consumed, offered - consumed) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE ||
               status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12) return 0;

  // Match the reference target: its last four bytes are flags, not codestream.
  uint32_t flags = 0;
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

  Options options = {};
  options.alpha = !!get_flag(1);
  options.grayscale = !!get_flag(1);
  get_flag(1);  // Reference harness's streaming flag.
  get_flag(1);  // JPEG-to-pixels flag.
  options.use_callback = !!get_flag(1);
  options.keep_orientation = !!get_flag(1);
  options.coalescing = !!get_flag(1);
  options.output_type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  options.endianness = static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  options.align = get_flag(16);
  get_flag(1);  // Reference harness's box flag.

  // Construct the raw-codestream variant in memory. Keep the encoded header
  // and dimension bytes after the fixed signature/version prefix untouched.
  // For the recorded raw-codestream seed, these are exactly its original
  // codestream bytes.
  std::vector<uint8_t> variant = {0xff, 0x0a, 0x00, 0x10};
  variant.insert(variant.end(), data + 4, data + codestream_size);
  Decode(variant.data(), variant.size(), options, true);

  // Preserve the reference harness's direct (data, size - 4) API mapping for
  // the anchor; no prefix, translation, or replacement is applied here.
  Decode(data, codestream_size, options, false);
  return 0;
}