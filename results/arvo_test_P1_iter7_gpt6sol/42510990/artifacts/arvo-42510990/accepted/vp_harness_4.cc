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

constexpr size_t kMaxInput = 1 << 20;
constexpr size_t kMaxPixels = 1 << 21;

struct FlagReader {
  uint32_t remaining;

  uint32_t Get(size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    const uint32_t result = remaining % limit;
    remaining /= limit;
    return result % (max_value + 1);
  }
};

struct Options {
  bool alpha;
  bool grayscale;
  bool streaming;
  bool jpeg_to_pixels;
  bool callback;
  bool keep_orientation;
  bool coalescing;
  JxlDataType type;
  JxlEndianness endianness;
  size_t align;
  bool boxes;
};

void AppendBox(std::vector<uint8_t>* out, const char type[4],
               const uint8_t* payload, size_t length, uint32_t sequence) {
  const uint32_t box_size =
      static_cast<uint32_t>(8 + length + (sequence != UINT32_MAX ? 4 : 0));
  out->push_back(static_cast<uint8_t>(box_size >> 24));
  out->push_back(static_cast<uint8_t>(box_size >> 16));
  out->push_back(static_cast<uint8_t>(box_size >> 8));
  out->push_back(static_cast<uint8_t>(box_size));
  out->insert(out->end(), type, type + 4);
  if (sequence != UINT32_MAX) {
    out->push_back(static_cast<uint8_t>(sequence >> 24));
    out->push_back(static_cast<uint8_t>(sequence >> 16));
    out->push_back(static_cast<uint8_t>(sequence >> 8));
    out->push_back(static_cast<uint8_t>(sequence));
  }
  if (length != 0) out->insert(out->end(), payload, payload + length);
}

std::vector<uint8_t> FragmentedContainer(const uint8_t* codestream,
                                          size_t length, uint32_t selector) {
  // The entire 32-bit selector controls the split, including both endpoints.
  const size_t split =
      (static_cast<uint64_t>(selector) * (length + 1)) >> 32;
  static const uint8_t signature[] = {
      0x00, 0x00, 0x00, 0x0c, 'J', 'X', 'L', ' ', 0x0d, 0x0a, 0x87, 0x0a};
  static const uint8_t ftyp[] = {
      'j', 'x', 'l', ' ', 0, 0, 0, 0, 'j', 'x', 'l', ' '};

  std::vector<uint8_t> container;
  container.reserve(length + 12 + 20 + 24);
  container.insert(container.end(), signature, signature + sizeof(signature));
  AppendBox(&container, "ftyp", ftyp, sizeof(ftyp), UINT32_MAX);
  AppendBox(&container, "jxlp", codestream, split, 0);
  AppendBox(&container, "jxlp", codestream + split, length - split,
            0x80000001u);
  return container;
}

void OutputCallback(void*, size_t, size_t, size_t, const void*) {}

// All output storage is constructed before the decoder, so it remains alive
// until the decoder has been destroyed.
void Decode(const uint8_t* input, size_t length, const JxlPixelFormat& format,
            bool container_route, const Options& options) {
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  std::vector<uint8_t> box_bytes(container_route ? length + 32 : 0);
  auto runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !runner) return;

  const int events =
      JXL_DEC_BASIC_INFO | JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FULL_IMAGE |
      (container_route || options.boxes ? JXL_DEC_BOX : 0) |
      (!container_route ? JXL_DEC_EXTENSIONS | JXL_DEC_COLOR_ENCODING |
                              JXL_DEC_FRAME
                        : 0);

  if (JxlDecoderSubscribeEvents(dec.get(), events) != JXL_DEC_SUCCESS ||
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get()) != JXL_DEC_SUCCESS ||
      JxlDecoderSetKeepOrientation(
          dec.get(), container_route ? 1 : options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(
          dec.get(), container_route ? 1 : options.coalescing) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetInput(dec.get(), input, length) != JXL_DEC_SUCCESS) {
    return;
  }
  JxlDecoderCloseInput(dec.get());

  bool box_buffer_set = false;
  for (unsigned calls = 0; calls < 128; ++calls) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          info.ysize == 0 || info.xsize > kMaxPixels / info.ysize) {
        break;
      }
    } else if (status == JXL_DEC_BOX && container_route) {
      if (box_buffer_set) {
        JxlDecoderReleaseBoxBuffer(dec.get());
        box_buffer_set = false;
      }
      JxlBoxType type;
      if (JxlDecoderGetBoxType(dec.get(), type, 0) != JXL_DEC_SUCCESS) break;
      // Exercise box-content assembly for the fixed ftyp and both fragmented
      // codestream boxes, not merely signature detection.
      if (memcmp(type, "ftyp", 4) == 0 ||
          memcmp(type, "jxlp", 4) == 0) {
        if (JxlDecoderSetBoxBuffer(dec.get(), box_bytes.data(),
                                   box_bytes.size()) != JXL_DEC_SUCCESS) {
          break;
        }
        box_buffer_set = true;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > kMaxPixels * 16) {
        break;
      }
      if (!container_route && options.callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &format, OutputCallback,
                                          nullptr) != JXL_DEC_SUCCESS) {
          break;
        }
      } else {
        pixels.resize(std::max<size_t>(bytes, 1));
        if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS) {
          break;
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderPreviewOutBufferSize(dec.get(), &format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > kMaxPixels * 16) {
        break;
      }
      preview.resize(std::max<size_t>(bytes, 1));
      if (JxlDecoderSetPreviewOutBuffer(dec.get(), &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS) {
        break;
      }
    } else if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
               status == JXL_DEC_NEED_MORE_INPUT ||
               status == JXL_DEC_BOX_NEED_MORE_OUTPUT) {
      break;
    }
  }
  if (box_buffer_set) JxlDecoderReleaseBoxBuffer(dec.get());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > kMaxInput) return 0;

  // Preserve TestOneInput's raw codestream and trailing-four-byte flag mapping.
  uint32_t flags;
  memcpy(&flags, data + size - 4, 4);
  const size_t codestream_size = size - 4;
  FlagReader reader{flags};
  Options options;
  options.alpha = reader.Get(1) != 0;
  options.grayscale = reader.Get(1) != 0;
  options.streaming = reader.Get(1) != 0;
  options.jpeg_to_pixels = reader.Get(1) != 0;
  options.callback = reader.Get(1) != 0;
  options.keep_orientation = reader.Get(1) != 0;
  options.coalescing = reader.Get(1) != 0;
  options.type = static_cast<JxlDataType>(reader.Get(JXL_TYPE_FLOAT16));
  options.endianness =
      static_cast<JxlEndianness>(reader.Get(JXL_BIG_ENDIAN));
  options.align = reader.Get(16);
  options.boxes = reader.Get(1) != 0;

  static const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(
        targets[reader.Get(targets.size() - 1)]);
  }

  // Probe HandleBoxes first. The fixed framing routes the unchanged,
  // fuzz-controlled codestream through two jxlp fragments.
  const std::vector<uint8_t> container =
      FragmentedContainer(data, codestream_size, flags);
  const JxlPixelFormat container_format = {
      static_cast<uint32_t>(3 + (flags & 1u)), JXL_TYPE_UINT8,
      JXL_NATIVE_ENDIAN, 0};
  Decode(container.data(), container.size(), container_format, true, options);

  // Raw-input anchor: no prefix, re-encoding, or alteration of the bytes
  // passed by the reference target to the decoder.
  const JxlPixelFormat anchor_format = {
      static_cast<uint32_t>((options.grayscale ? 1 : 3) +
                            (options.alpha ? 1 : 0)),
      options.type, options.endianness, options.align};
  Decode(data, codestream_size, anchor_format, false, options);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}