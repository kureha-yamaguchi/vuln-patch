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

struct OutputSink {
  std::mutex mutex;
  uint8_t value = 0;
};

void PixelCallback(void* opaque, size_t, size_t, size_t num_pixels,
                   const void* pixels) {
  if (num_pixels == 0 || pixels == nullptr) return;
  auto* sink = static_cast<OutputSink*>(opaque);
  const std::lock_guard<std::mutex> lock(sink->mutex);
  sink->value ^= static_cast<const uint8_t*>(pixels)[0];
}

struct DecodeOptions {
  JxlPixelFormat format;
  bool streaming;
  bool callback;
  bool keep_orientation;
  bool coalescing;
  bool inspect_channels;
};

// Returns whether the parsed image declared an alpha or shifted extra channel.
int Decode(const uint8_t* bytes, size_t size, const DecodeOptions& options,
           bool use_runner) {
  OutputSink sink;
  auto runner = JxlThreadParallelRunnerMake(
      nullptr, std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
      JXL_DEC_SUCCESS) {
    return 0;
  }
  if (use_runner &&
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS) {
    return 0;
  }
  if (JxlDecoderSetKeepOrientation(dec.get(), options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), options.coalescing) !=
          JXL_DEC_SUCCESS) {
    return 0;
  }

  size_t supplied = 0;
  size_t current_chunk = 0;
  auto supply = [&]() -> bool {
    if (current_chunk != 0) {
      const size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > current_chunk || remaining > supplied) return false;
      supplied -= remaining;
    }
    if (supplied == size) return false;
    const size_t count =
        options.streaming ? std::min<size_t>(64, size - supplied)
                          : size - supplied;
    if (JxlDecoderSetInput(dec.get(), bytes + supplied, count) !=
        JXL_DEC_SUCCESS) {
      return false;
    }
    supplied += count;
    current_chunk = count;
    if (supplied == size) JxlDecoderCloseInput(dec.get());
    return true;
  };
  if (!supply()) return 0;

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  JxlBasicInfo info = {};
  bool have_info = false;
  int alpha_or_shifted = 0;
  unsigned frames = 0;

  for (unsigned steps = 0; steps < 512; ++steps) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!supply()) break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) break;
      have_info = true;
      if (info.xsize == 0 || info.ysize == 0 ||
          info.xsize > (1u << 21) / info.ysize) {
        break;
      }

      // Inspect the actual channel layout before rendering this same frame.
      if (options.inspect_channels) {
        for (uint32_t c = 0; c < info.num_extra_channels; ++c) {
          JxlExtraChannelInfo extra = {};
          if (JxlDecoderGetExtraChannelInfo(dec.get(), c, &extra) ==
                  JXL_DEC_SUCCESS &&
              (extra.type == JXL_CHANNEL_ALPHA || extra.dim_shift != 0)) {
            alpha_or_shifted = 1;
          }
        }
      }
    } else if (status == JXL_DEC_FRAME) {
      // Exercise the frame-header entry point before the frame's U8 render.
      JxlFrameHeader header = {};
      if (JxlDecoderGetFrameHeader(dec.get(), &header) != JXL_DEC_SUCCESS)
        break;
      if (++frames > 2u + (header.duration != 0)) break;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
      if (options.callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &options.format,
                                          PixelCallback, &sink) !=
            JXL_DEC_SUCCESS) {
          break;
        }
      } else {
        size_t needed = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &options.format,
                                         &needed) != JXL_DEC_SUCCESS ||
            needed > (1u << 27)) {
          break;
        }
        pixels.resize(needed);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &options.format,
                                        pixels.data(), pixels.size()) !=
            JXL_DEC_SUCCESS) {
          break;
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t needed = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &options.format,
                                         &needed) != JXL_DEC_SUCCESS ||
          needed > (1u << 27)) {
        break;
      }
      preview.resize(needed);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &options.format,
                                        preview.data(), preview.size()) !=
          JXL_DEC_SUCCESS) {
        break;
      }
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
      break;
    }
  }
  return alpha_or_shifted;
}

int TestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;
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

  const bool get_alpha = !!getFlag(1);
  const bool get_grayscale = !!getFlag(1);
  const bool use_streaming = !!getFlag(1);
  (void)getFlag(1);  // jpeg_to_pixels
  const bool use_callback = !!getFlag(1);
  const bool keep_orientation = !!getFlag(1);
  const bool coalescing = !!getFlag(1);
  const JxlDataType output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  const size_t alignment = getFlag(16);
  (void)getFlag(1);  // decode_boxes

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  const DecodeOptions options = {
      {static_cast<uint32_t>((get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0)),
       output_type, endianness, alignment},
      use_streaming, use_callback, keep_orientation, coalescing, true};
  const int layout = Decode(data, size, options, true);
  hwy::SetSupportedTargetsForTest(0);
  return layout;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Preserve the reference target's codestream and trailing-four-byte mapping.
  const int alpha_or_shifted = TestOneInput(data, size);
  if (size < 12) return 0;

  // Build a raw-codestream variant. Only the signature and initial header
  // bytes are fixed; the image, frame, channel, and group fields remain the
  // fuzz-controlled bytes, including their full encoded ranges.
  std::vector<uint8_t> raw = {0xff, 0x0a, 0x00, 0x10};
  raw.insert(raw.end(), data + 4, data + size - 4);

  // Exercise the same channel layout through a separate, sequential U8
  // decoder. Both RGB and RGBA remain selectable by mutations of the seed.
  const uint32_t channels =
      ((data[8] & 1u) ^ static_cast<unsigned>(alpha_or_shifted)) ? 4 : 3;
  const DecodeOptions u8 = {
      {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0},
      false, false, true, true, false};
  Decode(raw.data(), raw.size(), u8, false);
  return 0;
}