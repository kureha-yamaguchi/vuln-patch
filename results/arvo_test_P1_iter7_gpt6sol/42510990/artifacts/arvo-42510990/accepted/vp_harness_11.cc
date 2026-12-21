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

// Support the public API signatures used by different libjxl versions.
template <typename Decoder, typename Target, typename Encoding>
JxlDecoderStatus GetEncodedProfile(
    JxlDecoderStatus (*get)(Decoder, Target, Encoding), JxlDecoder* dec,
    const JxlPixelFormat*, JxlColorEncoding* encoding) {
  return get(dec, JXL_COLOR_PROFILE_TARGET_DATA, encoding);
}

template <typename Decoder, typename Format, typename Target,
          typename Encoding>
JxlDecoderStatus GetEncodedProfile(
    JxlDecoderStatus (*get)(Decoder, Format, Target, Encoding),
    JxlDecoder* dec, const JxlPixelFormat* format,
    JxlColorEncoding* encoding) {
  return get(dec, format, JXL_COLOR_PROFILE_TARGET_DATA, encoding);
}

void Decode(const uint8_t* bytes, size_t length, uint32_t channels,
            bool prefer_encoded_profile) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  const JxlPixelFormat format = {channels, JXL_TYPE_UINT8,
                                 JXL_NATIVE_ENDIAN, 0};
  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                         JXL_DEC_FULL_IMAGE) != JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) return;
  JxlDecoderCloseInput(dec.get());

  bool dimensions_acceptable = false;
  std::vector<uint8_t> pixels;
  for (unsigned step = 0; step < 64; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) return;
      dimensions_acceptable =
          info.xsize != 0 && info.ysize != 0 &&
          uint64_t(info.xsize) * info.ysize <= (1u << 21);
      if (!dimensions_acceptable) return;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      if (prefer_encoded_profile) {
        JxlColorEncoding encoding;
        if (GetEncodedProfile(&JxlDecoderGetColorAsEncodedProfile, dec.get(),
                              &format, &encoding) == JXL_DEC_SUCCESS) {
          // This changes the color-profile route used by the subsequent
          // pixel decode, rather than merely querying metadata.
          (void)JxlDecoderSetPreferredColorProfile(dec.get(), &encoding);
        }
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!dimensions_acceptable) return;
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
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    } else {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 12 || size > (1u << 16)) return 0;

  // Match TestOneInput: its final four bytes are flags, not codestream data.
  const size_t codestream_size = size - 4;
  uint32_t flags;
  memcpy(&flags, data + codestream_size, sizeof(flags));
  const uint32_t channels = ((flags & 1) && !(flags & 2)) ? 4 : 3;

  // First probe the narrow edge-group route. Keep the fuzzed codestream body,
  // but synthesize a raw FF 0A header with a fuzz-controlled large dimension.
  // Its 257..512 range crosses a 256-pixel group boundary; all 256 possible
  // edge widths remain available to the fuzzer.
  std::vector<uint8_t> edge;
  edge.reserve(codestream_size);
  edge.push_back(0xff);
  edge.push_back(0x0a);
  edge.insert(edge.end(), data + 2, data + codestream_size);
  const uint8_t edge_width_bits =
      static_cast<uint8_t>(data[2] ^ data[codestream_size]);
  edge[2] = static_cast<uint8_t>((edge[2] & 0x07) |
                                 ((edge_width_bits & 0x1f) << 3));
  edge[3] = static_cast<uint8_t>((edge[3] & 0xf0) | 0x08 |
                                 (edge_width_bits >> 5));
  Decode(edge.data(), edge.size(), channels, true);

  // Exercise the profile-selected rendering route on the unchanged seed
  // before the ordinary anchored decode.
  Decode(data, codestream_size, channels, true);
  Decode(data, codestream_size, channels, false);
  return 0;
}