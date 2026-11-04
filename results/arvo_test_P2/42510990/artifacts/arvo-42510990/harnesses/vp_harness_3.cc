// Copyright (c) the JPEG XL Project Authors. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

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

int external_code = 0;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool decode_boxes;
  bool coalescing;
  uint32_t random_seed;
};

void ConsumeBytes(const uint8_t* p, size_t n) {
  for (size_t i = 0; i < n; ++i) external_code ^= (p[i] ? p[i] : ~0);
}

// Read-only color queries; includes an API-consistency oracle.
void QueryColor(JxlDecoder* dec, JxlColorProfileTarget target) {
  JxlColorEncoding enc;
  memset(&enc, 0, sizeof(enc));
  if (JXL_DEC_SUCCESS ==
      JxlDecoderGetColorAsEncodedProfile(dec, nullptr, target, &enc)) {
    external_code ^= static_cast<int>(enc.color_space) ^
                     static_cast<int>(enc.transfer_function);
  }
  size_t icc_size = 0;
  if (JXL_DEC_SUCCESS ==
          JxlDecoderGetICCProfileSize(dec, nullptr, target, &icc_size) &&
      icc_size > 0 && icc_size < (1u << 24)) {
    std::vector<uint8_t> icc(icc_size);
    if (JXL_DEC_SUCCESS !=
        JxlDecoderGetColorAsICCProfile(dec, nullptr, target, icc.data(),
                                       icc.size())) {
      fprintf(stderr,
              "[oracle:icc_size_mismatch] ICC size %zu reported but "
              "retrieval with that size failed\n",
              icc_size);
      std::abort();
    }
    ConsumeBytes(icc.data(), std::min<size_t>(icc.size(), 64));
  }
}

// mode 0: anchored decode, same options as reference, plus read-only getters.
// mode 1: same bytes, with rendering-affecting options (preferred profile,
//         intensity target, frame skipping).
bool DecodeJpegXl(const uint8_t* jxl, size_t size, size_t max_pixels,
                  const FuzzSpec& spec, int mode) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    abort();
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing)) {
    abort();
  }

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  size_t iterations = 0;

  for (;;) {
    if (++iterations > 10000) return false;
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    switch (status) {
      case JXL_DEC_ERROR:
      case JXL_DEC_NEED_MORE_INPUT:
        return false;
      case JXL_DEC_SUCCESS:
        return true;
      case JXL_DEC_BASIC_INFO: {
        if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
          return false;
        }
        if (info.xsize == 0 || info.ysize == 0) return false;
        if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
          return false;
        }
        if (info.have_preview &&
            static_cast<uint64_t>(info.preview.xsize) * info.preview.ysize >
                max_pixels) {
          return false;
        }
        for (uint32_t ec = 0; ec < info.num_extra_channels && ec < 16; ++ec) {
          JxlExtraChannelInfo eci;
          if (JXL_DEC_SUCCESS ==
              JxlDecoderGetExtraChannelInfo(dec.get(), ec, &eci)) {
            external_code ^= static_cast<int>(eci.type) ^ eci.bits_per_sample;
            if (eci.name_length > 0 && eci.name_length < 4096) {
              std::vector<char> name(eci.name_length + 1);
              if (JXL_DEC_SUCCESS ==
                  JxlDecoderGetExtraChannelName(dec.get(), ec, name.data(),
                                                name.size())) {
                ConsumeBytes(reinterpret_cast<const uint8_t*>(name.data()),
                             eci.name_length);
              }
            }
          }
        }
        if (mode == 1) {
          static const float kTargets[4] = {0.f, 80.f, 255.f, 4000.f};
          JxlDecoderSetDesiredIntensityTarget(
              dec.get(), kTargets[(spec.random_seed >> 3) & 3]);
          if (spec.random_seed & 0x40) {
            JxlDecoderSkipFrames(dec.get(), 1);
          }
        }
        break;
      }
      case JXL_DEC_COLOR_ENCODING: {
        QueryColor(dec.get(), JXL_COLOR_PROFILE_TARGET_ORIGINAL);
        QueryColor(dec.get(), JXL_COLOR_PROFILE_TARGET_DATA);
        if (mode == 1) {
          JxlColorEncoding pref;
          memset(&pref, 0, sizeof(pref));
          pref.color_space =
              spec.get_grayscale ? JXL_COLOR_SPACE_GRAY : JXL_COLOR_SPACE_RGB;
          pref.white_point = JXL_WHITE_POINT_D65;
          pref.primaries = JXL_PRIMARIES_SRGB;
          pref.transfer_function = (spec.random_seed & 0x100)
                                       ? JXL_TRANSFER_FUNCTION_LINEAR
                                       : JXL_TRANSFER_FUNCTION_SRGB;
          pref.rendering_intent = JXL_RENDERING_INTENT_PERCEPTUAL;
          JxlDecoderSetPreferredColorProfile(dec.get(), &pref);
          // Re-query after preference: DATA target may have changed.
          QueryColor(dec.get(), JXL_COLOR_PROFILE_TARGET_DATA);
        }
        break;
      }
      case JXL_DEC_NEED_PREVIEW_OUT_BUFFER: {
        size_t psize = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderPreviewOutBufferSize(dec.get(), &format, &psize)) {
          return false;
        }
        if (psize > (size_t(1) << 28)) return false;
        preview.resize(psize);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                          preview.size())) {
          return false;
        }
        break;
      }
      case JXL_DEC_PREVIEW_IMAGE:
        if (!preview.empty()) ConsumeBytes(preview.data(), 16 < preview.size() ? 16 : preview.size());
        break;
      case JXL_DEC_FRAME: {
        JxlFrameHeader fh;
        if (JXL_DEC_SUCCESS == JxlDecoderGetFrameHeader(dec.get(), &fh)) {
          external_code ^= fh.duration ^ fh.is_last;
          if (fh.name_length > 0 && fh.name_length < 4096) {
            std::vector<char> name(fh.name_length + 1);
            if (JXL_DEC_SUCCESS ==
                JxlDecoderGetFrameName(dec.get(), name.data(), name.size())) {
              ConsumeBytes(reinterpret_cast<const uint8_t*>(name.data()),
                           fh.name_length);
            }
          }
        }
        break;
      }
      case JXL_DEC_NEED_IMAGE_OUT_BUFFER: {
        size_t bsize = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &bsize)) {
          return false;
        }
        if (bsize > (size_t(1) << 28)) return false;
        pixels.resize(bsize);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                           pixels.data(),
                                                           pixels.size())) {
          return false;
        }
        break;
      }
      case JXL_DEC_FULL_IMAGE:
        if (!pixels.empty()) {
          ConsumeBytes(pixels.data(), std::min<size_t>(pixels.size(), 64));
        }
        break;
      default:
        return false;
    }
  }
}

int TestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) abort();
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);

  // Anchored decode: reference byte mapping, extra read-only API queries.
  DecodeJpegXl(data, size, max_pixels, spec, /*mode=*/0);

  // Same bytes, rendering pipeline altered by color/intensity preferences.
  DecodeJpegXl(data, size, max_pixels, spec, /*mode=*/1);

  // Same bytes with RGB8 output forced, to hit the U8 write stage directly.
  FuzzSpec spec8 = spec;
  spec8.output_type = JXL_TYPE_UINT8;
  spec8.get_grayscale = false;
  DecodeJpegXl(data, size, max_pixels, spec8, /*mode=*/0);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  return TestOneInput(data, size);
}