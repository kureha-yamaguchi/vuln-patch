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
constexpr size_t kMaxInput = 1u << 16;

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

bool ReasonableImage(const JxlBasicInfo& info) {
  return info.xsize != 0 && info.ysize != 0 &&
         info.xsize <= kMaxPixels / info.ysize;
}

// Offer a raw codestream in small windows. Never offer its final byte: the
// intended render is an early flush, not final-frame decoding.
void ProbePartialFlush(const std::vector<uint8_t>& codestream,
                       const FuzzSpec& spec, uint16_t boundary,
                       uint8_t chunk_control, void* runner) {
  if (codestream.size() < 3) return;

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner, runner) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), spec.coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  const JxlPixelFormat format = {
      static_cast<uint32_t>(3 + (boundary & 1)), JXL_TYPE_UINT8,
      JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;
  const size_t last = codestream.size() - 1;
  const size_t step = 1 + (chunk_control & 15);
  size_t start = 0;
  size_t end = 0;
  size_t flush_limit = last;
  bool input_set = false;
  bool have_info = false;
  bool output_set = false;

  for (size_t iterations = 0; iterations < 256; ++iterations) {
    if (!input_set) {
      if (end >= flush_limit) return;
      end = std::min(flush_limit, end + step);
      if (JxlDecoderSetInput(dec.get(), codestream.data() + start,
                             end - start) != JXL_DEC_SUCCESS) {
        return;
      }
      input_set = true;
    }

    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info = {};
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !ReasonableImage(info)) {
        return;
      }
      have_info = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) return;
      size_t bytes = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > 4 * kMaxPixels) {
        return;
      }
      pixels.resize(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
      output_set = true;

      // This call precedes any possible final-frame render. Continue feeding
      // partial input if flushing is not yet possible at this event.
      JxlDecoderFlushImage(dec.get());

      // Carve a payload boundary from the seed's trailing control bytes.
      // Every available partial boundary can be selected by mutations.
      if (end < last) {
        flush_limit = end + 1 + boundary % (last - end);
      }
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (output_set) {
        JxlDecoderFlushImage(dec.get());
      }
      const size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > end - start) return;
      start = end - remaining;
      input_set = false;
      if (end >= flush_limit) return;
    } else if (status == JXL_DEC_FRAME) {
      continue;
    } else {
      // In particular, do not continue this probe into final-frame decoding.
      return;
    }
  }
}

void RunAnchor(const uint8_t* data, size_t size, const FuzzSpec& spec,
               void* runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;
  if (JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner, runner) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), spec.coalescing) != JXL_DEC_SUCCESS) {
    return;
  }

  const JxlPixelFormat format = {
      static_cast<uint32_t>((spec.get_grayscale ? 1 : 3) +
                            (spec.get_alpha ? 1 : 0)),
      spec.output_type, spec.output_endianness, spec.output_align};
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  bool have_info = false;

  // Preserve the reference target's unmodified codestream slice and pixel
  // format. Its streaming flag changes only how that slice is supplied.
  size_t start = 0;
  size_t end = 0;
  bool input_set = false;
  bool closed = false;
  std::mt19937 chunks(spec.random_seed);

  for (size_t iterations = 0; iterations < 1024; ++iterations) {
    if (!input_set && !closed) {
      if (spec.use_streaming && end < size) {
        end = std::min(size, end + 1 + (chunks() % 32));
      } else {
        end = size;
      }
      if (JxlDecoderSetInput(dec.get(), data + start, end - start) !=
          JXL_DEC_SUCCESS) {
        return;
      }
      input_set = true;
      if (end == size) {
        JxlDecoderCloseInput(dec.get());
        closed = true;
      }
    }

    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info = {};
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !ReasonableImage(info)) {
        return;
      }
      have_info = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) return;
      size_t bytes = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > 16 * kMaxPixels) {
        return;
      }
      pixels.resize(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > 16 * kMaxPixels) {
        return;
      }
      preview.resize(bytes);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (closed) return;
      const size_t remaining = JxlDecoderReleaseInput(dec.get());
      if (remaining > end - start) return;
      start = end - remaining;
      input_set = false;
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR) {
      return;
    } else if (status == JXL_DEC_JPEG_NEED_MORE_OUTPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > kMaxInput) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  const size_t codestream_size = size - 4;
  const uint16_t boundary =
      static_cast<uint16_t>(data[size - 4]) |
      static_cast<uint16_t>(data[size - 3]) << 8;
  const uint8_t chunk_control = data[size - 2];

  size_t used_flag_bits = 0;
  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    const uint32_t result = flags % limit;
    flags /= limit;
    return static_cast<uint32_t>(result % (max_value + 1));
  };

  FuzzSpec spec = {};
  spec.random_seed = flags ^ codestream_size;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  const size_t target = getFlag(targets.size() - 1);
  hwy::SetSupportedTargetsForTest(targets[target]);

  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  if (runner) {
    // Construct a raw FF 0A stream for the partial-flush probe. For the
    // recorded raw-codestream seed this splices back its exact original body.
    std::vector<uint8_t> raw = {0xff, 0x0a};
    const size_t body_start =
        codestream_size >= 2 && data[0] == 0xff && data[1] == 0x0a ? 2 : 0;
    raw.insert(raw.end(), data + body_start, data + codestream_size);

    ProbePartialFlush(raw, spec, boundary, chunk_control, runner.get());
    RunAnchor(data, codestream_size, spec, runner.get());
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}