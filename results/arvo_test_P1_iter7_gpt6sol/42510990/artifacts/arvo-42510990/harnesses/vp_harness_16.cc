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

void Decode(const uint8_t* bytes, size_t size, uint32_t flags,
            const JxlPixelFormat& format, bool keep_orientation,
            bool coalescing, bool partial) {
  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);

  if (partial) {
    // This version's setter returns void. Select progressive pass rendering
    // before supplying any frame data.
    JxlDecoderSetProgressiveDetail(dec.get(),
                                   static_cast<ProgressiveDetail>(1));
  }

  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                         JXL_DEC_FULL_IMAGE) != JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  std::vector<uint8_t> input;
  size_t offered = size;
  if (partial) {
    // Include the raw codestream signature, but leave a fuzz-controlled
    // portion of the frame unavailable at the first flush opportunity.
    offered = 2 + (static_cast<size_t>(flags >> 16) * (size - 2)) / 65536;
    input.assign(bytes, bytes + offered);
    if (JxlDecoderSetInput(dec.get(), input.data(), input.size()) !=
        JXL_DEC_SUCCESS) {
      return;
    }
  } else {
    // The anchor uses precisely the original codestream slice: the last four
    // fuzz bytes are options, not codestream bytes.
    if (JxlDecoderSetInput(dec.get(), bytes, size) != JXL_DEC_SUCCESS) return;
    JxlDecoderCloseInput(dec.get());
  }

  std::vector<uint8_t> pixels;
  bool output_set = false;
  bool closed = !partial;
  unsigned flushes = 0;

  for (unsigned events = 0; events < 128; ++events) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t output_size = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &output_size) !=
              JXL_DEC_SUCCESS ||
          output_size > (1u << 25)) {
        return;
      }
      pixels.resize(output_size);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
      output_set = true;
    } else if (status == JXL_DEC_NEED_MORE_INPUT && partial) {
      if (output_set && offered < size && flushes < 3) {
        // Flush while the decoder still lacks frame bytes. Continue feeding
        // the same frame so subsequent boundaries exercise partial rendering.
        JxlDecoderFlushImage(dec.get());
        ++flushes;
      }

      if (offered == size) {
        if (closed) return;
        JxlDecoderCloseInput(dec.get());
        closed = true;
        continue;
      }

      const size_t left = JxlDecoderReleaseInput(dec.get());
      if (left > input.size()) return;
      std::vector<uint8_t> next(input.end() - left, input.end());
      const size_t chunk = 1 + (flags & 15) + size / 16;
      const size_t add = std::min(chunk, size - offered);
      next.insert(next.end(), bytes + offered, bytes + offered + add);
      offered += add;
      input.swap(next);
      if (JxlDecoderSetInput(dec.get(), input.data(), input.size()) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FRAME || status == JXL_DEC_FULL_IMAGE) {
      continue;
    } else {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > (1u << 18)) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  // Preserve the reference target's suffix-bit mapping for the anchor.
  uint32_t remaining = flags;
  const auto get_flag = [&remaining](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = remaining % limit;
    remaining /= limit;
    return result % (max_value + 1);
  };

  const bool alpha = get_flag(1) != 0;
  const bool grayscale = get_flag(1) != 0;
  get_flag(1);  // Reference streaming selection.
  get_flag(1);  // JPEG-to-pixels selection.
  get_flag(1);  // Callback selection.
  const bool keep_orientation = get_flag(1) != 0;
  const bool coalescing = get_flag(1) != 0;
  const JxlDataType output_type =
      static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  const JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  const size_t alignment = get_flag(16);
  get_flag(1);  // Box selection.

  const uint32_t channels = (grayscale ? 1 : 3) + (alpha ? 1 : 0);
  const JxlPixelFormat anchor_format = {
      channels, output_type, endianness, alignment};
  const JxlPixelFormat flush_format = {
      channels, JXL_TYPE_UINT8, endianness, 0};

  // For the recorded raw FF 0A seed these are the original codestream bytes.
  // For mutated signatures, keep the payload but build a raw codestream
  // signature so mutations can still reach the streaming frame path.
  std::vector<uint8_t> streaming(data, data + codestream_size);
  streaming[0] = 0xff;
  streaming[1] = 0x0a;
  Decode(streaming.data(), streaming.size(), flags, flush_format,
         keep_orientation, coalescing, true);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  }
  Decode(data, codestream_size, flags, anchor_format, keep_orientation,
         coalescing, false);
  hwy::SetSupportedTargetsForTest(0);
  return 0;
}