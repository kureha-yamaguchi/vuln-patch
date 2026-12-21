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

struct FuzzSpec {
  bool alpha;
  bool grayscale;
  bool streaming;
  bool keep_orientation;
  bool coalescing;
  JxlDataType output_type;
  JxlEndianness endianness;
  size_t alignment;
  uint32_t random_seed;
};

void Decode(const uint8_t* input, size_t size, const FuzzSpec& spec,
            bool early_flush, size_t boundary, size_t chunk_size,
            uint32_t early_channels) {
  auto runner = JxlThreadParallelRunnerMake(
      nullptr, early_flush
                   ? 1
                   : std::min<size_t>(
                         2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);

  int events = JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
               JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
               JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
               JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX;
  if (early_flush) events |= JXL_DEC_FRAME_PROGRESSION;
  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS) return;
  if (JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), spec.coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  // This is the distinct route: request intermediate frame progress, then
  // flush while only a fuzz-controlled prefix of the frame is available.
  if (early_flush &&
      JxlDecoderSetProgressiveDetail(dec.get(), JXL_PROGRESSIVE_DETAIL_PASS) !=
          JXL_DEC_SUCCESS) {
    return;
  }

  JxlPixelFormat format = {
      early_flush ? early_channels
                  : static_cast<uint32_t>((spec.grayscale ? 1 : 3) +
                                          (spec.alpha ? 1 : 0)),
      early_flush ? JXL_TYPE_UINT8 : spec.output_type,
      early_flush ? JXL_NATIVE_ENDIAN : spec.endianness,
      early_flush ? 0 : spec.alignment};

  const size_t limit = early_flush ? boundary : size;
  size_t offered = std::min(limit, chunk_size);
  if (offered == 0 ||
      JxlDecoderSetInput(dec.get(), input, offered) != JXL_DEC_SUCCESS) {
    return;
  }
  if (!early_flush && offered == size) JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  bool output_installed = false;
  bool have_info = false;
  JxlBasicInfo info = {};

  for (unsigned calls = 0; calls < 512; ++calls) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) break;
      have_info = true;
      if (info.xsize == 0 || info.ysize == 0 ||
          info.xsize > (1u << 21) ||
          info.ysize > (1u << 21) / info.xsize) {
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
      if (!have_info) break;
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
      output_installed = true;
    } else if (status == JXL_DEC_FRAME_PROGRESSION) {
      if (early_flush && output_installed) {
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (early_flush && output_installed) {
        JxlDecoderFlushImage(dec.get());
      }
      if (offered == limit) break;

      size_t unused = JxlDecoderReleaseInput(dec.get());
      if (unused > offered) break;
      size_t consumed = offered - unused;
      size_t increment = early_flush ? chunk_size : (spec.streaming ? 7 : size);
      offered += std::min(increment, limit - offered);
      if (JxlDecoderSetInput(dec.get(), input + consumed, offered - consumed) !=
          JXL_DEC_SUCCESS) {
        break;
      }
      if (!early_flush && offered == size) JxlDecoderCloseInput(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE ||
               status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
      break;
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
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec = {};
  spec.random_seed = flags ^ codestream_size;
  spec.alpha = !!get_flag(1);
  spec.grayscale = !!get_flag(1);
  spec.streaming = !!get_flag(1);
  (void)get_flag(1);  // jpeg_to_pixels in the reference harness
  (void)get_flag(1);  // callback selection in the reference harness
  spec.keep_orientation = !!get_flag(1);
  spec.coalescing = !!get_flag(1);
  spec.output_type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  spec.endianness = static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  spec.alignment = get_flag(16);
  (void)get_flag(1);  // decode_boxes in the reference harness

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  // Build the raw-codestream variant in memory. For the recorded FF 0A seed,
  // these are precisely its original codestream bytes; subsequent mutations
  // control both the frame contents and the streaming boundary.
  std::vector<uint8_t> variant;
  variant.reserve(codestream_size);
  variant.push_back(0xFF);
  variant.push_back(0x0A);
  variant.insert(variant.end(), data + 2, data + codestream_size);

  const size_t field = (static_cast<size_t>(data[2]) << 8) | data[3];
  const size_t boundary =
      codestream_size / 2 + field % (codestream_size - codestream_size / 2);
  const size_t chunk_size = 1 + ((data[0] ^ data[1]) % 23);
  Decode(variant.data(), variant.size(), spec, true, boundary, chunk_size,
         3u + (data[2] & 1u));

  // Preserve the reference harness's main input mapping: its final four
  // bytes select options, and the preceding bytes enter the decoder intact.
  Decode(data, codestream_size, spec, false, codestream_size,
         spec.streaming ? 7 : codestream_size, 0);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}