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

constexpr size_t kMaxOutputBytes = 8u << 20;
constexpr uint32_t kMaxPixels = 1u << 21;

struct AnchorOptions {
  JxlPixelFormat format;
  bool keep_orientation;
  bool coalescing;
};

bool SetOutputBuffer(JxlDecoder* dec, const JxlPixelFormat& format,
                     std::vector<uint8_t>* pixels) {
  size_t bytes = 0;
  if (JxlDecoderImageOutBufferSize(dec, &format, &bytes) != JXL_DEC_SUCCESS ||
      bytes > kMaxOutputBytes) {
    return false;
  }
  pixels->resize(bytes);
  return JxlDecoderSetImageOutBuffer(dec, &format, pixels->data(),
                                     pixels->size()) == JXL_DEC_SUCCESS;
}

// Exercise a nonfinal modular render before making the complete codestream
// available. The decoder and its buffers are destroyed before `stream`.
void DrivePartialRender(const std::vector<uint8_t>& stream,
                        const uint8_t* controls) {
  if (stream.size() < 32) return;

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> extra_pixels;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return;
  }

  // These output choices affect how decoded alpha and color channels are
  // delivered while the frame is being flushed.
  JxlDecoderSetUnpremultiplyAlpha(dec.get(), true);
  JxlDecoderSetDesiredIntensityTarget(
      dec.get(), 100.0f + static_cast<float>(controls[0]));

  const JxlPixelFormat rgba = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  const JxlPixelFormat extra_format = {1, JXL_TYPE_UINT8,
                                       JXL_NATIVE_ENDIAN, 0};

  const size_t n = stream.size();
  const size_t cuts[3] = {
      n / 2 + controls[1] % (n / 8 + 1),
      n - 1 - controls[2] % (n / 8 + 1),
      n,
  };

  size_t consumed = 0;
  bool have_output = false;
  bool have_frame = false;
  uint32_t num_extra_channels = 0;

  for (size_t part = 0; part < 3; ++part) {
    const size_t available = cuts[part];
    if (available <= consumed ||
        JxlDecoderSetInput(dec.get(), stream.data() + consumed,
                           available - consumed) != JXL_DEC_SUCCESS) {
      return;
    }
    if (part == 2) JxlDecoderCloseInput(dec.get());

    bool need_more = false;
    for (unsigned steps = 0; steps < 64; ++steps) {
      const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_BASIC_INFO) {
        JxlBasicInfo info;
        if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
            static_cast<uint64_t>(info.xsize) * info.ysize > kMaxPixels) {
          return;
        }
        num_extra_channels = info.num_extra_channels;
      } else if (status == JXL_DEC_FRAME) {
        have_frame = true;
      } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        if (!SetOutputBuffer(dec.get(), rgba, &pixels)) return;
        have_output = true;

        if (num_extra_channels != 0) {
          size_t bytes = 0;
          if (JxlDecoderExtraChannelBufferSize(dec.get(), &extra_format,
                                               &bytes, 0) == JXL_DEC_SUCCESS &&
              bytes <= kMaxOutputBytes) {
            extra_pixels.resize(bytes);
            JxlDecoderSetExtraChannelBuffer(
                dec.get(), &extra_format, extra_pixels.data(),
                extra_pixels.size(), 0);
          }
        }
      } else if (status == JXL_DEC_NEED_MORE_INPUT) {
        need_more = true;
        break;
      } else if (status == JXL_DEC_FULL_IMAGE) {
        have_frame = false;
      } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
        return;
      }
    }

    // With input still withheld, this requests FinalizeDecoding(..., false):
    // the modular image is cloned rather than consumed by final-frame render.
    if (part != 2 && have_frame && have_output) {
      JxlDecoderFlushImage(dec.get());
    }
    if (!need_more || part == 2) return;

    const size_t unused = JxlDecoderReleaseInput(dec.get());
    if (unused > available - consumed) return;
    consumed = available - unused;
  }
}

// Preserve the reference target's codestream mapping: its last four input
// bytes are options, not codestream bytes.
void DriveAnchor(const uint8_t* codestream, size_t size,
                 const AnchorOptions& options) {
  std::vector<uint8_t> pixels;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  const size_t workers = std::min<size_t>(
      2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, workers);
  if (!runner ||
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), options.coalescing) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), codestream, size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  for (unsigned steps = 0; steps < 64; ++steps) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          static_cast<uint64_t>(info.xsize) * info.ysize > kMaxPixels) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!SetOutputBuffer(dec.get(), options.format, &pixels)) return;
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 36) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  (void)get_flag(1);  // Reference streaming choice; both routes run here.
  (void)get_flag(1);  // JPEG-to-pixels choice.
  (void)get_flag(1);  // Callback choice; use a U8 buffer for the render path.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Box choice; the anchor remains a raw codestream.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  // Fixed raw-modular signature and initial header; keep the fuzzed,
  // bit-packed dimensions, channel layout, transforms and group data intact.
  // For the recorded seed this is the same codestream as the anchor.
  std::vector<uint8_t> stream = {0xff, 0x0a, 0x00, 0x10};
  stream.insert(stream.end(), data + 4, data + std::min<size_t>(10, codestream_size));
  if (codestream_size > 10) {
    stream.insert(stream.end(), data + 10, data + codestream_size);
  }

  DrivePartialRender(stream, data + codestream_size);

  const AnchorOptions options = {
      {static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
       type, endianness, alignment},
      keep_orientation,
      coalescing,
  };
  DriveAnchor(data, codestream_size, options);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}