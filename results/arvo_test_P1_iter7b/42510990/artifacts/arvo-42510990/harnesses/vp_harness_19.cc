#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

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

// Drive the full non-streaming decode path, pumping ProcessInput to completion
// so FinalizeFrame -> Flush -> ModularFrameDecoder::FinalizeDecoding runs on the
// whole image (H1). coalescing_override lets us re-enter the same region via a
// different option path than the reference harness takes.
void RunDecode(const uint8_t* jxl, size_t size, const FuzzSpec& spec,
               bool coalescing_override) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation)) {
    return;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetCoalescing(dec.get(), coalescing_override)) {
    return;
  }

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  // Non-streaming: all input at once (same as reference harness).
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  size_t max_pixels = 1 << 21;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      // Gate on pixel count the same way the reference flow effectively does
      // through max_pixels; but do NOT clamp the geometry fields — they are
      // exactly what drives the vulnerable rect/xsize arithmetic.
      if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
        // Still keep going to exercise header/geometry handling, but avoid
        // allocating huge buffers below.
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // ignore
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        std::vector<uint8_t> preview(buffer_size);
        if (JXL_DEC_SUCCESS != JxlDecoderSetPreviewOutBuffer(
                                   dec.get(), &format, preview.data(),
                                   preview.size())) {
          break;
        }
      }
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader frame_header;
      JxlDecoderGetFrameHeader(dec.get(), &frame_header);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Guard against absurd buffer sizes while still letting the decoder
      // compute and use the (possibly inconsistent) geometry internally.
      if (buffer_size > (size_t(1) << 28)) break;
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(),
                                 pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Continue; there may be more frames.
    } else if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      // Not driving JPEG reconstruction here.
    } else if (status == JXL_DEC_BOX) {
      // ignore boxes
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }

  if (size < 4) return 0;

  // Mirror the reference harness's byte->spec mapping exactly: the last 4 bytes
  // are a flag word consumed from the END, and the payload shrinks by 4.
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;

  auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) return 0;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ static_cast<uint32_t>(payload_size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // ANCHOR: drive the full non-streaming decode exactly as the reference
  // harness does for the PoC bytes, reaching FinalizeFrame -> Flush ->
  // ModularFrameDecoder::FinalizeDecoding -> RenderRect -> ProcessRow.
  RunDecode(data, payload_size, spec, spec.coalescing);

  // NEW ROUTE: re-enter the same FinalizeDecoding/RenderRect region with the
  // opposite coalescing setting. For multi-frame / referenced-frame modular
  // content this selects a different buffer-indexing / blending branch feeding
  // the same geometry-trusting ProcessBuffers path — a code path the reference
  // harness does not take for this input, letting the fixed build explore a
  // route the original fix may not have hardened.
  RunDecode(data, payload_size, spec, !spec.coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}