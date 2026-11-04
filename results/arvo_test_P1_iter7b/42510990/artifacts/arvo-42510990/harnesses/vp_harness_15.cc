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

// Route: djxl_fuzzer with keep_orientation=false and a non-identity-orientation
// image, so the external-image export runs UndoOrientation after a full decode.
// We keep the reference harness's byte-to-API mapping (whole buffer passed to
// JxlDecoderSetInput, no prefix consumed), so the recorded PoC still drives the
// render pipeline / ProcessRow path, but we force keep_orientation=0 and always
// request an interleaved uint8 image-out buffer plus a full flush, so the decode
// finishes into UndoOrientation along a path the generic fuzzer does not pin.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;

  // Carve a single control byte from the TAIL (so the leading bytes that form
  // the JXL signature/header are untouched and the PoC maps unchanged).
  // We give libFuzzer the whole range for the output-format selection, but we
  // pin keep_orientation to false to force the UndoOrientation export path.
  uint8_t ctrl = data[size - 1];
  bool get_alpha = (ctrl & 1);
  bool get_grayscale = (ctrl & 2);
  JxlDataType out_type = (ctrl & 4) ? JXL_TYPE_FLOAT : JXL_TYPE_UINT8;
  JxlEndianness endian = (ctrl & 8) ? JXL_BIG_ENDIAN : JXL_NATIVE_ENDIAN;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get())) {
    return 0;
  }

  // Force the UndoOrientation route: library will apply the image's declared
  // orientation during export (ConvertToExternal / UndoOrientation), rather
  // than keeping it. This is the distinguishing route for this harness.
  if (JXL_DEC_SUCCESS != JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE)) {
    return 0;
  }
  // Coalescing on, so multi-frame/animation geometry is normalized into the
  // single output buffer path that then feeds UndoOrientation.
  JxlDecoderSetCoalescing(dec.get(), JXL_TRUE);

  // Feed the whole buffer exactly like the reference harness (no prefix
  // consumed, no re-encoding), so the recorded PoC remains a valid trigger.
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, out_type, endian, 0};

  JxlBasicInfo info;
  bool have_info = false;

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // All input already provided and closed; nothing more to do.
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        // Gate on a sane pixel count the way the real fuzzer does, to avoid
        // self-inflicted OOM on the fixed build.
        uint64_t npix = (uint64_t)info.xsize * (uint64_t)info.ysize;
        if (npix > (1ull << 21)) {
          break;
        }
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Nothing to do; continue to pixels.
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Also drive the preview output path (another orientation-carrying
      // export), if a preview was declared.
      size_t pv_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &pv_size)) {
        if (pv_size > 0 && pv_size < (size_t)(64u << 20)) {
          preview_pixels.resize(pv_size);
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size());
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t pv_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &pv_size)) {
        break;
      }
      if (pv_size == 0 || pv_size >= (size_t)(64u << 20)) break;
      preview_pixels.resize(pv_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      // Nothing specific; next we get the image-out buffer request.
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buf_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size)) {
        break;
      }
      if (buf_size == 0 || buf_size >= (size_t)(128u << 20)) {
        break;
      }
      pixels.resize(buf_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // The frame was rendered and exported through UndoOrientation (because
      // keep_orientation=false). Keep going in case of multiple frames.
      // Touch the output so it is not optimized away.
      if (!pixels.empty()) {
        volatile uint8_t sink = pixels[0] ^ pixels[pixels.size() - 1];
        (void)sink;
      }
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // Unknown / unhandled event: stop to keep the harness fast.
      break;
    }
  }

  (void)have_info;
  return 0;
}