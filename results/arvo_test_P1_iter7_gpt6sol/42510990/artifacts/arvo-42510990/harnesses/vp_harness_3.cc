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

bool Configure(JxlDecoder* dec, bool keep_orientation, bool coalescing) {
  return JxlDecoderSubscribeEvents(
             dec, JXL_DEC_BASIC_INFO | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE) ==
             JXL_DEC_SUCCESS &&
         JxlDecoderSetKeepOrientation(dec, keep_orientation) ==
             JXL_DEC_SUCCESS &&
         JxlDecoderSetCoalescing(dec, coalescing) == JXL_DEC_SUCCESS;
}

// Offer a larger prefix of the same codestream. `consumed` preserves any
// unconsumed bytes returned by ReleaseInput between offers.
bool FeedPrefix(JxlDecoder* dec, const uint8_t* bytes, size_t limit,
                size_t* consumed, const JxlPixelFormat& format,
                std::vector<uint8_t>* pixels, bool* output_ready,
                bool* finished) {
  if (*finished || limit <= *consumed) return !*finished;
  if (JxlDecoderSetInput(dec, bytes + *consumed, limit - *consumed) !=
      JXL_DEC_SUCCESS) {
    return false;
  }

  for (unsigned step = 0; step < 64; ++step) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec);
    if (status == JXL_DEC_NEED_MORE_INPUT) {
      const size_t remaining = JxlDecoderReleaseInput(dec);
      *consumed = limit - remaining;
      return true;
    }
    if (status == JXL_DEC_SUCCESS) {
      *finished = true;
      return true;
    }
    if (status == JXL_DEC_ERROR) return false;

    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec, &info) != JXL_DEC_SUCCESS ||
          uint64_t(info.xsize) * info.ysize > (1u << 21)) {
        return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t required = 0;
      if (JxlDecoderImageOutBufferSize(dec, &format, &required) !=
              JXL_DEC_SUCCESS ||
          required > (1u << 24)) {
        return false;
      }
      pixels->resize(required);
      if (JxlDecoderSetImageOutBuffer(dec, &format, pixels->data(),
                                      pixels->size()) != JXL_DEC_SUCCESS) {
        return false;
      }
      *output_ready = true;
    }
  }
  return false;
}

void TryEarlyFlush(JxlDecoder* dec, bool output_ready, bool finished) {
  if (output_ready && !finished) {
    (void)JxlDecoderFlushImage(dec);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 22 || size > (1u << 20)) return 0;

  // Match djxl_fuzzer's codestream/flag split. In particular, the anchor
  // below passes data and codestream_size directly, without re-encoding it.
  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  (void)get_flag(1);  // Reference harness's streaming flag.
  (void)get_flag(1);  // JPEG-to-pixels flag.
  (void)get_flag(1);  // Callback flag.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType output_type =
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  (void)get_flag(1);  // Box flag.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  const JxlPixelFormat format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      output_type, endianness, alignment};

  // A raw modular-codestream scaffold. Preserve the seed's header-field
  // bytes explicitly and without range reduction, then splice in its
  // remaining group/channel data. The fixed bytes select the raw FF 0A
  // dialect; the corresponding mutations still control the header fields.
  uint8_t header[] = {
      0xff, 0x0a, 0x00, 0x10, 0x00, 0x01, 0x88, 0x22, 0x09,
      0x00, 0x80, 0x00, 0x07, 0x01, 0x00, 0x84, 0x01};
  for (size_t i = 5; i < sizeof(header); ++i) header[i] = data[i];
  std::vector<uint8_t> variant(header, header + sizeof(header));
  variant.insert(variant.end(), data + sizeof(header),
                 data + codestream_size);

  auto dec = JxlDecoderMake(nullptr);
  if (dec && Configure(dec.get(), keep_orientation, coalescing)) {
    size_t consumed = 0;
    bool output_ready = false;
    bool finished = false;
    std::vector<uint8_t> pixels;

    // Parse an incomplete frame, then exercise the public decoder's reset
    // path on that parsed state before requesting nonfinal modular renders.
    const size_t first_cut = variant.size() / 2;
    (void)FeedPrefix(dec.get(), variant.data(), first_cut, &consumed, format,
                     &pixels, &output_ready, &finished);
    TryEarlyFlush(dec.get(), output_ready, finished);

    JxlDecoderReset(dec.get());
    if (Configure(dec.get(), keep_orientation, coalescing)) {
      consumed = 0;
      output_ready = false;
      finished = false;
      pixels.clear();

      const size_t second_cut = variant.size() - 16;
      if (FeedPrefix(dec.get(), variant.data(), second_cut, &consumed, format,
                     &pixels, &output_ready, &finished)) {
        TryEarlyFlush(dec.get(), output_ready, finished);

        // Continue the *same* codestream after the early flush, but retain
        // trailing bytes so this route requests another nonfinal render.
        const size_t third_cut = variant.size() - 8;
        if (FeedPrefix(dec.get(), variant.data(), third_cut, &consumed, format,
                       &pixels, &output_ready, &finished)) {
          TryEarlyFlush(dec.get(), output_ready, finished);
        }
      }
    }
  }

  // Anchor: the original PoC's bytes-to-decoder mapping, including removal
  // of exactly its four trailing option bytes.
  auto anchor = JxlDecoderMake(nullptr);
  if (anchor && Configure(anchor.get(), keep_orientation, coalescing) &&
      JxlDecoderSetInput(anchor.get(), data, codestream_size) ==
          JXL_DEC_SUCCESS) {
    JxlDecoderCloseInput(anchor.get());
    std::vector<uint8_t> pixels;
    for (unsigned step = 0; step < 64; ++step) {
      JxlDecoderStatus status = JxlDecoderProcessInput(anchor.get());
      if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        size_t required = 0;
        if (JxlDecoderImageOutBufferSize(anchor.get(), &format, &required) !=
                JXL_DEC_SUCCESS ||
            required > (1u << 24)) {
          break;
        }
        pixels.resize(required);
        if (JxlDecoderSetImageOutBuffer(anchor.get(), &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS) {
          break;
        }
      } else if (status == JXL_DEC_BASIC_INFO) {
        JxlBasicInfo info;
        if (JxlDecoderGetBasicInfo(anchor.get(), &info) != JXL_DEC_SUCCESS ||
            uint64_t(info.xsize) * info.ysize > (1u << 21)) {
          break;
        }
      } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
                 status == JXL_DEC_NEED_MORE_INPUT) {
        break;
      }
    }
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}