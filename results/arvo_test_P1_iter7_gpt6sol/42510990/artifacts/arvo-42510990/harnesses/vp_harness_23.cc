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
constexpr size_t kMaxOutputBytes = 1u << 26;

struct DecodeOptions {
  JxlPixelFormat format;
  bool keep_orientation;
  bool coalescing;
  bool use_callback;
};

struct CallbackSink {
  uint32_t value = 0;
};

void ImageCallback(void* opaque, size_t, size_t, size_t num_pixels,
                   const void* pixels) {
  if (num_pixels && pixels) {
    static_cast<CallbackSink*>(opaque)->value ^=
        *static_cast<const uint8_t*>(pixels);
  }
}

void AppendBE32(std::vector<uint8_t>* out, uint32_t value) {
  out->push_back(static_cast<uint8_t>(value >> 24));
  out->push_back(static_cast<uint8_t>(value >> 16));
  out->push_back(static_cast<uint8_t>(value >> 8));
  out->push_back(static_cast<uint8_t>(value));
}

void AppendJxlp(std::vector<uint8_t>* out, uint32_t sequence,
                const uint8_t* fragment, size_t length) {
  AppendBE32(out, static_cast<uint32_t>(12 + length));
  out->push_back('j');
  out->push_back('x');
  out->push_back('l');
  out->push_back('p');
  AppendBE32(out, sequence);
  out->insert(out->end(), fragment, fragment + length);
}

std::vector<uint8_t> FragmentedContainer(const uint8_t* codestream,
                                         size_t length, uint32_t flags) {
  std::vector<uint8_t> container;
  container.reserve(12 + 20 + 24 + length);

  const uint8_t signature[12] = {
      0x00, 0x00, 0x00, 0x0c, 'J', 'X', 'L', ' ',
      0x0d, 0x0a, 0x87, 0x0a};
  container.insert(container.end(), signature, signature + sizeof(signature));

  AppendBE32(&container, 20);
  const uint8_t ftyp[16] = {
      'f', 't', 'y', 'p', 'j', 'x', 'l', ' ',
      0,   0,   0,   0,   'j', 'x', 'l', ' '};
  container.insert(container.end(), ftyp, ftyp + sizeof(ftyp));

  // Every split, including an empty first or final fragment, is reachable.
  const size_t split = static_cast<size_t>(flags) % (length + 1);
  AppendJxlp(&container, 0, codestream, split);
  AppendJxlp(&container, 0x80000001u, codestream + split, length - split);
  return container;
}

void Decode(const uint8_t* input, size_t input_size,
            const DecodeOptions& options, bool inspect_boxes,
            bool use_reference_runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  const int events =
      JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS | JXL_DEC_COLOR_ENCODING |
      JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
      JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX;
  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS) return;

  JxlThreadParallelRunnerPtr runner;
  if (use_reference_runner) {
    static const size_t workers =
        std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
    runner = JxlThreadParallelRunnerMake(nullptr, workers);
    if (!runner ||
        JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                    runner.get()) != JXL_DEC_SUCCESS) {
      return;
    }
  }

  if (JxlDecoderSetKeepOrientation(dec.get(), options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec.get(), options.coalescing) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), input, input_size) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  CallbackSink sink;
  bool image_output_set = false;
  bool preview_output_set = false;

  for (unsigned step = 0; step < 256; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.ysize == 0 ||
          info.xsize > kMaxPixels / static_cast<size_t>(info.ysize)) {
        return;
      }
    } else if (status == JXL_DEC_BOX && inspect_boxes) {
      // Query the framing of boxes encountered by the fragmented-codestream
      // path, before continuing codestream assembly.
      uint64_t raw_box_size = 0;
      if (JxlDecoderGetBoxSizeRaw(dec.get(), &raw_box_size) !=
              JXL_DEC_SUCCESS ||
          raw_box_size > input_size) {
        return;
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      if (preview_output_set) return;
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &options.format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > kMaxOutputBytes) {
        return;
      }
      preview.resize(bytes);
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &options.format,
                                        preview.data(), preview.size()) !=
          JXL_DEC_SUCCESS) {
        return;
      }
      preview_output_set = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (image_output_set) return;
      if (options.use_callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &options.format,
                                          ImageCallback, &sink) !=
            JXL_DEC_SUCCESS) {
          return;
        }
      } else {
        size_t bytes = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &options.format, &bytes) !=
                JXL_DEC_SUCCESS ||
            bytes > kMaxOutputBytes) {
          return;
        }
        pixels.resize(bytes);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &options.format,
                                        pixels.data(), pixels.size()) !=
            JXL_DEC_SUCCESS) {
          return;
        }
      }
      image_output_set = true;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      image_output_set = false;
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > (1u << 20) + 4) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  const uint32_t container_flags = flags;
  const size_t codestream_size = size - 4;

  size_t used_flag_bits = 0;
  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    const uint32_t result = flags % limit;
    flags /= static_cast<uint32_t>(limit);
    return result % (max_value + 1);
  };

  const bool get_alpha = !!getFlag(1);
  const bool get_grayscale = !!getFlag(1);
  const bool use_streaming = !!getFlag(1);
  const bool jpeg_to_pixels = !!getFlag(1);
  const bool use_callback = !!getFlag(1);
  const bool keep_orientation = !!getFlag(1);
  const bool coalescing = !!getFlag(1);
  const JxlDataType output_type =
      static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  const JxlEndianness output_endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  const size_t output_align = getFlag(16);
  const bool decode_boxes = !!getFlag(1);
  (void)use_streaming;
  (void)jpeg_to_pixels;
  (void)decode_boxes;

  // Exercise HandleBoxes and jxlp codestream assembly before the raw-input
  // anchor. The codestream bytes themselves are copied without translation.
  const std::vector<uint8_t> container =
      FragmentedContainer(data, codestream_size, container_flags);
  const DecodeOptions fragmented = {
      {static_cast<uint32_t>(3 + ((container_flags >> 16) & 1u)),
       JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0},
      keep_orientation, coalescing, false};
  Decode(container.data(), container.size(), fragmented,
         /*inspect_boxes=*/true, /*use_reference_runner=*/false);

  // Preserve the reference target's trailing-flags mapping and its raw
  // (data, size-minus-flags) input for the recorded seed.
  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  const size_t target_index = getFlag(targets.size() - 1);
  hwy::SetSupportedTargetsForTest(targets[target_index]);

  const DecodeOptions raw = {
      {static_cast<uint32_t>((get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0)),
       output_type, output_endianness, output_align},
      keep_orientation, coalescing, use_callback};
  Decode(data, codestream_size, raw,
         /*inspect_boxes=*/false, /*use_reference_runner=*/true);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}