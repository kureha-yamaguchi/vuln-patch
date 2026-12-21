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

// The color-profile API has had both three- and four-argument signatures.
// Deduce the signature from the declaration in the installed project header.
template <typename Decoder, typename Target, typename Encoding>
JxlDecoderStatus QueryEncodedProfile(
    JxlDecoderStatus (*fn)(Decoder*, Target, Encoding*), JxlDecoder* dec,
    const JxlPixelFormat*, JxlColorEncoding* encoding) {
  return fn(dec, static_cast<Target>(1), encoding);
}

template <typename Decoder, typename Format, typename Target,
          typename Encoding>
JxlDecoderStatus QueryEncodedProfile(
    JxlDecoderStatus (*fn)(Decoder*, Format*, Target, Encoding*),
    JxlDecoder* dec, const JxlPixelFormat* format,
    JxlColorEncoding* encoding) {
  return fn(dec, format, static_cast<Target>(1), encoding);
}

void Decode(const uint8_t* input, size_t input_size, JxlDataType output_type,
            bool inspect_profile) {
  std::vector<uint8_t> pixels;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JxlDecoderSubscribeEvents(
          dec.get(),
          JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING | JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetKeepOrientation(dec.get(), false) != JXL_DEC_SUCCESS) {
    return;
  }

  JxlPixelFormat format = {3, output_type, JXL_NATIVE_ENDIAN, 0};
  if (JxlDecoderSetInput(dec.get(), input, input_size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  bool dimensions_ok = false;
  for (unsigned step = 0; step < 32; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) return;
      dimensions_ok =
          info.xsize != 0 && info.ysize != 0 &&
          static_cast<uint64_t>(info.xsize) * info.ysize <= (1u << 20);
      if (!dimensions_ok) return;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      if (inspect_profile) {
        JxlColorEncoding encoding;
        const JxlDecoderStatus profile_status = QueryEncodedProfile(
            &JxlDecoderGetColorAsEncodedProfile, dec.get(), &format, &encoding);
        // Make the metadata query affect the ensuing pixel-output path.
        if (profile_status == JXL_DEC_SUCCESS) format.num_channels = 4;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!dimensions_ok) return;
      size_t bytes = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes == 0 || bytes > (1u << 24)) {
        return;
      }
      pixels.resize(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // The reference target reserves its final four bytes for flags.
  if (size < 8 || size > (1u << 16)) return 0;
  const size_t codestream_size = size - 4;

  // Use the recorded seed's codestream unchanged. Float output avoids merely
  // repeating the U8 writer fault while exercising orientation-aware output.
  Decode(data, codestream_size, JXL_TYPE_FLOAT, true);

  // Construct a raw codestream with fixed signature bytes. Keep the remaining
  // header and modular-frame bytes fuzz-controlled, including the dimensions,
  // and vary header bits independently for orientation/layout exploration.
  std::vector<uint8_t> variant;
  variant.reserve(codestream_size);
  variant.push_back(0xff);
  variant.push_back(0x0a);
  variant.insert(variant.end(), data + 2, data + codestream_size);
  if (variant.size() > 6) {
    variant[6] = static_cast<uint8_t>(
        (variant[6] & 0xc7u) | ((data[size - 4] & 7u) << 3));
  }
  Decode(variant.data(), variant.size(), JXL_TYPE_FLOAT, true);

  // Retain an unmodified, U8-output anchor after the distinct profile and
  // orientation-output routes have run.
  Decode(data, codestream_size, JXL_TYPE_UINT8, false);
  return 0;
}