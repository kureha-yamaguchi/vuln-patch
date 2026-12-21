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
constexpr size_t kMaxBuffer = 1u << 23;

struct Settings {
  bool alpha;
  bool grayscale;
  bool callback;
  bool keep_orientation;
  bool coalescing;
  JxlDataType type;
  JxlEndianness endianness;
  size_t alignment;
};

Settings ReadSettings(uint32_t flags, size_t* target_index,
                      size_t target_count) {
  const auto get_flag = [&flags](size_t maximum) {
    size_t limit = 1;
    while (limit <= maximum) limit <<= 1;
    const size_t result = flags % limit;
    flags /= static_cast<uint32_t>(limit);
    return result % (maximum + 1);
  };

  Settings s;
  s.alpha = get_flag(1) != 0;
  s.grayscale = get_flag(1) != 0;
  (void)get_flag(1);  // Reference harness's streaming flag.
  (void)get_flag(1);  // JPEG-to-pixels flag.
  s.callback = get_flag(1) != 0;
  s.keep_orientation = get_flag(1) != 0;
  s.coalescing = get_flag(1) != 0;
  s.type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  s.endianness = static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  s.alignment = get_flag(16);
  (void)get_flag(1);  // Decode-boxes flag.
  *target_index = target_count ? get_flag(target_count - 1) : 0;
  return s;
}

bool SmallImage(const JxlBasicInfo& info) {
  return info.xsize != 0 && info.ysize != 0 &&
         info.ysize <= kMaxPixels &&
         info.xsize <= kMaxPixels / info.ysize;
}

void ProbeEarlyFlush(const uint8_t* data, size_t codestream_size,
                     uint32_t flags) {
  if (codestream_size < 3) return;

  // Keep the raw codestream signature fixed; the frame header, group layout,
  // and payload remain the fuzzed bytes. The original input is used unchanged
  // by DecodeAnchor below.
  std::vector<uint8_t> stream = {0xff, 0x0a};
  stream.insert(stream.end(), data + 2, data + codestream_size);

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> extra_pixels;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO |
                                    JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE) != JXL_DEC_SUCCESS) {
    return;
  }

  JxlBasicInfo info = {};
  bool have_info = false;
  bool have_output = false;
  unsigned flushes = 0;
  const JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  // Never expose the final byte in this pass. Both the chunk size and the
  // second flush boundary vary with the seed's fuzzed option bytes.
  const size_t limit = stream.size() - 1;
  const size_t step = 1 + (flags & 63u);
  const size_t second_flush_boundary =
      1 + ((flags >> 6) % limit);
  size_t offered = std::min(limit, step);
  size_t consumed = 0;
  if (JxlDecoderSetInput(dec.get(), stream.data(), offered) !=
      JXL_DEC_SUCCESS) {
    return;
  }

  for (size_t calls = 0; calls < 4096; ++calls) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_BASIC_INFO) {
      have_info = JxlDecoderGetBasicInfo(dec.get(), &info) == JXL_DEC_SUCCESS &&
                  SmallImage(info);
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Negotiate the decoded stream's actual color profile before installing
      // output. This is a distinct public-API route into output preparation.
      JxlColorEncoding encoding;
      if (JxlDecoderGetColorAsEncodedProfile(
              dec.get(), JXL_COLOR_PROFILE_TARGET_DATA,
              &encoding) == JXL_DEC_SUCCESS) {
        (void)JxlDecoderSetPreferredColorProfile(dec.get(), &encoding);
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bytes = 0;
      if (!have_info ||
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes == 0 || bytes > kMaxBuffer) {
        break;
      }
      pixels.resize(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        break;
      }
      have_output = true;

      // Give an actual extra-channel output path a buffer when the codestream
      // declares one; its extent can differ from the color-channel extent.
      if (info.num_extra_channels != 0) {
        const JxlPixelFormat extra_format = {
            1, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
        size_t extra_bytes = 0;
        if (JxlDecoderExtraChannelBufferSize(
                dec.get(), &extra_format, &extra_bytes, 0) ==
                JXL_DEC_SUCCESS &&
            extra_bytes != 0 && extra_bytes <= kMaxBuffer) {
          extra_pixels.resize(extra_bytes);
          (void)JxlDecoderSetExtraChannelBuffer(
              dec.get(), &extra_format, extra_pixels.data(),
              extra_pixels.size(), 0);
        }
      }

      // Render with a frame payload that is still incomplete.
      (void)JxlDecoderFlushImage(dec.get());
      ++flushes;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (have_output && flushes < 2 &&
          offered >= second_flush_boundary) {
        (void)JxlDecoderFlushImage(dec.get());
        ++flushes;
      }
      consumed = offered - JxlDecoderReleaseInput(dec.get());
      if (offered == limit) break;
      offered = std::min(limit, offered + step);
      if (JxlDecoderSetInput(dec.get(), stream.data() + consumed,
                             offered - consumed) != JXL_DEC_SUCCESS) {
        break;
      }
    } else if (status == JXL_DEC_FRAME ||
               status == JXL_DEC_FULL_IMAGE) {
      if (status == JXL_DEC_FULL_IMAGE) break;
    } else {
      break;
    }
  }
}

volatile uint8_t callback_sink = 0;

void PixelCallback(void*, size_t, size_t, size_t count,
                   const void* pixels) {
  if (count != 0 && pixels != nullptr) {
    callback_sink ^= *static_cast<const uint8_t*>(pixels);
  }
}

void DecodeAnchor(const uint8_t* data, size_t codestream_size,
                  const Settings& settings) {
  static const size_t workers = std::min<size_t>(
      2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, workers);
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !runner) return;

  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), settings.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), settings.coalescing) !=
          JXL_DEC_SUCCESS) {
    return;
  }

  const uint32_t channels =
      (settings.grayscale ? 1 : 3) + (settings.alpha ? 1 : 0);
  const JxlPixelFormat format = {
      channels, settings.type, settings.endianness, settings.alignment};

  if (JxlDecoderSetInput(dec.get(), data, codestream_size) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info = {};
  bool small_image = false;
  for (size_t calls = 0; calls < 256; ++calls) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      small_image =
          JxlDecoderGetBasicInfo(dec.get(), &info) == JXL_DEC_SUCCESS &&
          SmallImage(info);
      if (!small_image) break;
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes == 0 || bytes > kMaxBuffer) {
        break;
      }
      preview.resize(bytes);
      if (JxlDecoderSetPreviewOutBuffer(
              dec.get(), &format, preview.data(), preview.size()) !=
          JXL_DEC_SUCCESS) {
        break;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!small_image) break;
      if (settings.callback) {
        if (JxlDecoderSetImageOutCallback(
                dec.get(), &format, PixelCallback, nullptr) !=
            JXL_DEC_SUCCESS) {
          break;
        }
      } else {
        size_t bytes = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
                JXL_DEC_SUCCESS ||
            bytes == 0 || bytes > kMaxBuffer) {
          break;
        }
        pixels.resize(bytes);
        if (JxlDecoderSetImageOutBuffer(
                dec.get(), &format, pixels.data(), pixels.size()) !=
            JXL_DEC_SUCCESS) {
          break;
        }
      }
    } else if (status == JXL_DEC_FULL_IMAGE ||
               status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_JPEG_NEED_MORE_OUTPUT) {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > (1u << 17)) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  size_t target_index = 0;
  const Settings settings =
      ReadSettings(flags, &target_index, targets.size());
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[target_index]);
  }

  // Exercise nonfinal FrameDecoder::Flush before the seeded full-input decode
  // can encounter the already-known final-frame crash.
  ProbeEarlyFlush(data, codestream_size, flags);
  DecodeAnchor(data, codestream_size, settings);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}