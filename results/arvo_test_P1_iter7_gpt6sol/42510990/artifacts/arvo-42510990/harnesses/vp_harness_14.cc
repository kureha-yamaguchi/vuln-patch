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
constexpr size_t kMaxBuffer = 1u << 24;

bool AcceptImage(const JxlBasicInfo& info) {
  return info.xsize != 0 && info.ysize != 0 &&
         info.xsize <= kMaxPixels &&
         info.ysize <= kMaxPixels / info.xsize;
}

// Exercise partial-frame rendering before the complete-input decode. The
// codestream signature is emitted explicitly; the remaining bytes are the
// fuzzed codestream, unchanged.
void RunEarlyFlush(const uint8_t* data, size_t codestream_size,
                   uint32_t flags) {
  if (codestream_size < 3 || data[0] != 0xff || data[1] != 0x0a) return;

  std::vector<uint8_t> stream;
  stream.reserve(codestream_size);
  stream.push_back(0xff);
  stream.push_back(0x0a);
  stream.insert(stream.end(), data + 2, data + codestream_size);

  auto dec = JxlDecoderMake(nullptr);
  auto runner = JxlThreadParallelRunnerMake(
      nullptr, std::min<size_t>(
                   2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  if (!dec || !runner ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetProgressiveDetail(dec.get(),
                                     JXL_PROGRESSIVE_DETAIL_PASSES) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE) != JXL_DEC_SUCCESS) {
    return;
  }

  const JxlPixelFormat format = {
      (flags & 1) ? 4u : 3u, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;
  bool output_installed = false;

  // The trailer controls the first exposure point across its entire range.
  // Subsequent exposures allow a valid header to reach the output-buffer
  // event even when that first point falls inside the header.
  const size_t first =
      2 + (static_cast<size_t>(flags >> 8) % (codestream_size - 1));
  size_t exposed = std::min(first, codestream_size);
  size_t consumed = 0;
  if (JxlDecoderSetInput(dec.get(), stream.data(), exposed) !=
      JXL_DEC_SUCCESS) {
    return;
  }

  for (unsigned i = 0; i < 512; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !AcceptImage(info)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t needed = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed == 0 || needed > kMaxBuffer) {
        return;
      }
      pixels.resize(needed);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
      output_installed = true;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Flush while this frame is still incomplete, then supply more of the
      // same codestream. Repeating this tests successive partial group states.
      if (output_installed && exposed < stream.size()) {
        (void)JxlDecoderFlushImage(dec.get());
      }
      const size_t unused = JxlDecoderReleaseInput(dec.get());
      if (unused > exposed) return;
      consumed = exposed - unused;
      if (exposed == stream.size()) return;
      exposed = std::min(stream.size(), exposed + 16);
      if (JxlDecoderSetInput(dec.get(), stream.data() + consumed,
                             exposed - consumed) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FRAME || status == JXL_DEC_FULL_IMAGE) {
      if (status == JXL_DEC_FULL_IMAGE) return;
    } else {
      return;
    }
  }
}

// Preserve the reference target's four-byte option trailer and pass its
// preceding bytes directly to the decoder.
void RunAnchor(const uint8_t* data, size_t codestream_size, uint32_t flags) {
  const auto get_flag = [&flags](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t value = flags % limit;
    flags /= limit;
    return value % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  const bool streaming = get_flag(1) != 0;
  (void)get_flag(1);  // jpeg_to_pixels
  (void)get_flag(1);  // use_callback
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t align = get_flag(16);
  (void)get_flag(1);  // decode_boxes

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return;
  hwy::SetSupportedTargetsForTest(targets[get_flag(targets.size() - 1)]);

  auto dec = JxlDecoderMake(nullptr);
  auto runner = JxlThreadParallelRunnerMake(
      nullptr, std::min<size_t>(
                   2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  if (!dec || !runner ||
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS) {
    hwy::SetSupportedTargetsForTest(0);
    return;
  }

  const JxlPixelFormat format = {
      static_cast<uint32_t>((grayscale ? 1 : 3) + (alpha ? 1 : 0)),
      type, endianness, align};
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  size_t exposed = streaming ? std::min<size_t>(16, codestream_size)
                             : codestream_size;
  size_t consumed = 0;
  if (JxlDecoderSetInput(dec.get(), data, exposed) != JXL_DEC_SUCCESS) {
    hwy::SetSupportedTargetsForTest(0);
    return;
  }
  if (!streaming) JxlDecoderCloseInput(dec.get());

  for (unsigned i = 0; i < 4096; ++i) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !AcceptImage(info)) {
        break;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER ||
               status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t needed = 0;
      const bool is_preview = status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER;
      const JxlDecoderStatus sized =
          is_preview ? JxlDecoderPreviewOutBufferSize(dec.get(), &format,
                                                     &needed)
                     : JxlDecoderImageOutBufferSize(dec.get(), &format,
                                                    &needed);
      if (sized != JXL_DEC_SUCCESS || needed == 0 ||
          needed > kMaxBuffer) {
        break;
      }
      std::vector<uint8_t>& buffer = is_preview ? preview : pixels;
      buffer.resize(needed);
      const JxlDecoderStatus installed =
          is_preview ? JxlDecoderSetPreviewOutBuffer(
                           dec.get(), &format, buffer.data(), buffer.size())
                     : JxlDecoderSetImageOutBuffer(
                           dec.get(), &format, buffer.data(), buffer.size());
      if (installed != JXL_DEC_SUCCESS) break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT && streaming) {
      const size_t unused = JxlDecoderReleaseInput(dec.get());
      if (unused > exposed) break;
      consumed = exposed - unused;
      if (exposed == codestream_size) break;
      exposed = std::min(codestream_size, exposed + 16);
      if (JxlDecoderSetInput(dec.get(), data + consumed,
                             exposed - consumed) != JXL_DEC_SUCCESS) {
        break;
      }
      if (exposed == codestream_size) JxlDecoderCloseInput(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    }
  }
  hwy::SetSupportedTargetsForTest(0);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 7 || size > (1u << 18)) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  RunEarlyFlush(data, codestream_size, flags);
  RunAnchor(data, codestream_size, flags);
  return 0;
}