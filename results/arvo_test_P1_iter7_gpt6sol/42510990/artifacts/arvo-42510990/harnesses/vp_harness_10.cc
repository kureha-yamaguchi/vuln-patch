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

// libjxl versions differ on whether this API takes a pixel-format argument.
// Select the declared signature rather than assuming one.
template <typename R, typename D, typename T, typename E>
void QueryEncodedProfile(R (*fn)(D, T, E), JxlDecoder* dec) {
  JxlColorEncoding encoding;
  (void)fn(dec, JXL_COLOR_PROFILE_TARGET_DATA, &encoding);
}

template <typename R, typename D, typename F, typename T, typename E>
void QueryEncodedProfile(R (*fn)(D, F, T, E), JxlDecoder* dec) {
  JxlPixelFormat format = {3, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  JxlColorEncoding encoding;
  (void)fn(dec, &format, JXL_COLOR_PROFILE_TARGET_DATA, &encoding);
}

void DecodeToBuffer(const uint8_t* bytes, size_t size,
                    const JxlPixelFormat& format, bool keep_orientation,
                    bool coalescing) {
  static JxlThreadParallelRunnerPtr runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::max<size_t>(
          1, std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads())));

  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !runner) return;

  const int events = JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                     JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                     JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE;
  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), bytes, size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  bool dimensions_ok = false;

  for (unsigned step = 0; step < 128; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.ysize == 0 || info.xsize == 0 ||
          info.ysize > (1u << 21) ||
          info.xsize > (1u << 21) / info.ysize) {
        return;
      }
      dimensions_ok = true;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // This is a separate public route through the parsed color state,
      // exercised before frame rendering can reach the original crash.
      QueryEncodedProfile(&JxlDecoderGetColorAsEncodedProfile, dec.get());
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t needed = 0;
      if (!dimensions_ok ||
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed > (1u << 25)) {
        return;
      }
      preview.resize(needed);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t needed = 0;
      if (!dimensions_ok ||
          JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed > (1u << 25)) {
        return;
      }
      pixels.resize(needed);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10 || size > (1u << 20)) return 0;

  // Keep the reference target's mapping: its last four bytes are flags, and
  // the preceding bytes are passed directly as the anchored codestream.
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

  const bool alpha = !!get_flag(1);
  const bool grayscale = !!get_flag(1);
  (void)get_flag(1);  // Reference streaming selection.
  (void)get_flag(1);  // JPEG-to-pixels selection.
  (void)get_flag(1);  // Callback selection; this target requests a buffer.
  const bool keep_orientation = !!get_flag(1);
  const bool coalescing = !!get_flag(1);
  const JxlDataType output_type =
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Box selection; the anchored input is a raw codestream.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  // Raw FF 0A scaffold. Preserve the seed's compressed body while exposing
  // two header bytes to the entire range of fuzz-controlled flag bytes. This
  // probes altered edge-group dimensions before replaying the exact anchor.
  std::vector<uint8_t> edge_stream = {0xff, 0x0a, 0x00, 0x10};
  edge_stream.insert(edge_stream.end(), data + 4, data + codestream_size);
  edge_stream[4] = data[size - 4];
  edge_stream[5] = data[size - 3];

  JxlPixelFormat edge_format = {
      static_cast<uint32_t>(alpha ? 4 : 3), JXL_TYPE_UINT8,
      JXL_NATIVE_ENDIAN, 0};
  DecodeToBuffer(edge_stream.data(), edge_stream.size(), edge_format,
                 keep_orientation, coalescing);

  JxlPixelFormat anchor_format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      output_type, endianness, alignment};
  DecodeToBuffer(data, codestream_size, anchor_format, keep_orientation,
                 coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}