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

void Decode(const uint8_t* bytes, size_t size, const JxlPixelFormat& format,
            bool streaming, size_t first_chunk, size_t chunk_step,
            bool keep_orientation, bool coalescing) {
  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!runner || !dec) return;

  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  JxlPixelFormat output_format = format;
  std::vector<uint8_t> pixels;
  bool buffer_installed = false;
  unsigned flushes = 0;
  size_t visible = streaming ? std::min(size, first_chunk) : size;
  size_t consumed = 0;
  bool closed = !streaming;

  if (JxlDecoderSetInput(dec.get(), bytes, visible) != JXL_DEC_SUCCESS) return;
  if (closed) JxlDecoderCloseInput(dec.get());

  for (unsigned iterations = 0; iterations < 256; ++iterations) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t out_size = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &output_format,
                                       &out_size) != JXL_DEC_SUCCESS ||
          out_size > (1u << 24)) {
        break;
      }
      pixels.resize(out_size);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &output_format,
                                      pixels.data(), pixels.size()) !=
          JXL_DEC_SUCCESS) {
        break;
      }
      buffer_installed = true;
      continue;
    }

    if (status == JXL_DEC_NEED_MORE_INPUT && streaming) {
      // Flush while frame data is still withheld, not after finalization.
      if (buffer_installed && visible < size && flushes < 3) {
        (void)JxlDecoderFlushImage(dec.get());
        ++flushes;
      }

      if (visible == size) {
        if (closed) break;
        JxlDecoderCloseInput(dec.get());
        closed = true;
        continue;
      }

      size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > visible) break;
      consumed = visible - remaining;
      visible += std::min(chunk_step, size - visible);
      if (JxlDecoderSetInput(dec.get(), bytes + consumed,
                             visible - consumed) != JXL_DEC_SUCCESS) {
        break;
      }
      continue;
    }

    if (status == JXL_DEC_BASIC_INFO ||
        status == JXL_DEC_COLOR_ENCODING ||
        status == JXL_DEC_FRAME ||
        status == JXL_DEC_FULL_IMAGE) {
      continue;
    }
    break;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;

  size_t used_flag_bits = 0;
  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    const uint32_t result = static_cast<uint32_t>(flags % limit);
    flags = static_cast<uint32_t>(flags / limit);
    return static_cast<uint32_t>(result % (max_value + 1));
  };

  // Preserve the reference target's flag consumption and pixel format for
  // the unmodified PoC slice.
  const bool get_alpha = getFlag(1) != 0;
  const bool get_grayscale = getFlag(1) != 0;
  const bool use_streaming = getFlag(1) != 0;
  (void)getFlag(1);  // jpeg_to_pixels
  (void)getFlag(1);  // use_callback
  const bool keep_orientation = getFlag(1) != 0;
  const bool coalescing = getFlag(1) != 0;
  const JxlDataType output_type =
      static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  const JxlEndianness output_endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  const size_t output_align = getFlag(16);
  (void)getFlag(1);  // decode_boxes

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  const size_t anchor_target = getFlag(targets.size() - 1);
  const size_t partial_target = (anchor_target + 1) % targets.size();

  // Construct a raw codestream for the early-flush route. The PoC already
  // begins with FF 0A, so its codestream bytes remain unchanged.
  std::vector<uint8_t> raw(data, data + codestream_size);
  raw[0] = 0xff;
  raw[1] = 0x0a;

  const size_t first_chunk =
      2 + (static_cast<size_t>(data[4]) * (codestream_size - 2)) / 255;
  const size_t chunk_step = 16 + static_cast<size_t>(data[5]);
  const JxlPixelFormat partial_format = {
      3u + static_cast<uint32_t>(data[2] & 1u),
      JXL_TYPE_UINT8, static_cast<JxlEndianness>(0), 0};

  // Use a different SIMD target for the partial-frame flush before the
  // anchored decode. This varies the writer's vector-width requirements.
  hwy::SetSupportedTargetsForTest(targets[partial_target]);
  Decode(raw.data(), raw.size(), partial_format, true, first_chunk,
         chunk_step, keep_orientation, coalescing);

  const JxlPixelFormat anchor_format = {
      static_cast<uint32_t>((get_grayscale ? 1 : 3) +
                            (get_alpha ? 1 : 0)),
      output_type, output_endianness, output_align};
  hwy::SetSupportedTargetsForTest(targets[anchor_target]);
  Decode(data, codestream_size, anchor_format, use_streaming,
         first_chunk, chunk_step, keep_orientation, coalescing);
  hwy::SetSupportedTargetsForTest(0);
  return 0;
}