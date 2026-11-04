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

// Decode the whole image, forcing a non-identity orientation handling route
// (keep_orientation=false) so that, after the render pipeline produces the
// decoded planes (the crash region: WriteToU8Stage::ProcessRow / RenderRect /
// ProcessBuffers / FinalizeDecoding), the external-image export path runs
// UndoOrientation over them.
bool DecodeFull(const uint8_t* jxl, size_t size, bool get_alpha,
                bool get_grayscale, JxlDataType output_type,
                JxlEndianness endianness, size_t align, bool use_callback,
                bool keep_orientation, bool coalescing) {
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
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return false;
  }
  // The variant: force keep_orientation off so that, when the metadata
  // declares a non-identity orientation, UndoOrientation runs during export.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? 1 : 0)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), coalescing)) {
    return false;
  }

  JxlBasicInfo info;
  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, output_type, endianness, align};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  struct CbData {
    size_t xsize = 0;
    size_t ysize = 0;
  };
  CbData cb;
  auto cb_fn = +[](void* opaque, size_t x, size_t y, size_t num_pixels,
                   const void* px) {
    (void)opaque;
    (void)x;
    (void)y;
    (void)num_pixels;
    (void)px;
  };

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        break;
      }
    } else if (status == JXL_DEC_EXTENSIONS) {
      // nothing
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // nothing
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // got preview; keep going
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader frame_header;
      JxlDecoderGetFrameHeader(dec.get(), &frame_header);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (use_callback) {
        cb.xsize = info.xsize;
        cb.ysize = info.ysize;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec.get(), &format, cb_fn, &cb)) {
          break;
        }
      } else {
        size_t buffer_size;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size())) {
          break;
        }
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // A frame finished; keep decoding further frames if present.
    } else if (status == JXL_DEC_JPEG_RECONSTRUCTION) {
      // Not handling JPEG reconstruction here.
    } else if (status == JXL_DEC_BOX) {
      // Ignore boxes.
    } else {
      break;
    }
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Match the reference harness's byte-to-API mapping exactly so the recorded
  // PoC remains a valid seed: last 4 bytes are the flags word, then the flags
  // are consumed by getFlag in the SAME ORDER as the reference target.
  if (size < 4) return 0;

  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  std::memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) {
        // Match reference behavior boundary without aborting the fuzzer.
        break;
      }
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  // Consume flags in the SAME order as the reference TestOneInput so that the
  // PoC's trailing flag bits land on the same decisions, EXCEPT we override
  // keep_orientation to false to force the UndoOrientation export route.
  bool get_alpha = !!getFlag(1);
  bool get_grayscale = !!getFlag(1);
  bool use_streaming = !!getFlag(1);
  (void)use_streaming;  // we always decode all-at-once here
  bool jpeg_to_pixels = !!getFlag(1);
  (void)jpeg_to_pixels;
  bool use_callback = !!getFlag(1);
  // Reference reads keep_orientation here; we read it to stay in sync but
  // then force it to false (the H8 variant: run UndoOrientation on export).
  bool poc_keep_orientation = !!getFlag(1);
  (void)poc_keep_orientation;
  bool keep_orientation = false;  // the point of this harness
  bool coalescing = !!getFlag(1);
  JxlDataType output_type =
      static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  JxlEndianness output_endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  size_t output_align = getFlag(16);
  bool decode_boxes = !!getFlag(1);
  (void)decode_boxes;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // Primary route: full decode with keep_orientation=false so that after the
  // render pipeline (WriteToU8Stage::ProcessRow / RenderRect / ProcessBuffers)
  // produces planes, the external-image export runs UndoOrientation over them
  // using dimensions taken from the metadata orientation.
  DecodeFull(data, size, get_alpha, get_grayscale, output_type,
             output_endianness, output_align, use_callback, keep_orientation,
             coalescing);

  // Second route around the same anchor: also run with keep_orientation=true
  // so the fuzzer can explore both export branches from the same parsed bytes.
  DecodeFull(data, size, get_alpha, get_grayscale, output_type,
             output_endianness, output_align, /*use_callback=*/!use_callback,
             /*keep_orientation=*/true, coalescing);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}