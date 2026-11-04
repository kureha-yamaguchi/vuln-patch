#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

// H1 route: drive the full-image (non-streaming, non-early-flush) decode path so
// that FinalizeFrame -> Flush -> ModularFrameDecoder::FinalizeDecoding runs with
// use_group_ids=false (modular frame), the direct caller that feeds the modular
// image into the render pipeline. This is a different call sequence than the
// streaming/early-flush PoC harness: we subscribe to a narrower event set,
// decode in one shot, and explicitly exercise the preview-image decode path
// (JxlDecoderPreviewOutBufferSize / SetPreviewOutBuffer) as a second public
// entry into the same render pipeline region before the full-image decode.

namespace {

// Carve a small boolean/int set from the tail of the input, mirroring the
// reference harness's "flags live in the last 4 bytes" convention so that the
// recorded PoC's byte-to-API mapping for the main codestream is preserved: the
// codestream bytes themselves are passed verbatim to JxlDecoderSetInput.
struct Spec {
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  bool want_preview;
  JxlDataType output_type;
  JxlEndianness output_endianness;
  uint32_t random_seed;
};

Spec CarveSpec(const uint8_t* data, size_t size) {
  Spec spec;
  uint32_t flags = 0;
  if (size >= 4) {
    memcpy(&flags, data + size - 4, 4);
  }
  spec.get_alpha = flags & 1;
  spec.get_grayscale = (flags >> 1) & 1;
  spec.keep_orientation = (flags >> 2) & 1;
  spec.coalescing = (flags >> 3) & 1;
  spec.want_preview = (flags >> 4) & 1;
  spec.output_type =
      static_cast<JxlDataType>(((flags >> 5) & 1) ? JXL_TYPE_UINT8
                                                  : JXL_TYPE_UINT8);
  spec.output_endianness =
      static_cast<JxlEndianness>(((flags >> 6) & 1) ? JXL_BIG_ENDIAN
                                                    : JXL_LITTLE_ENDIAN);
  spec.random_seed = flags;
  return spec;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // The flag bytes live in the last 4; the codestream fed to the API keeps the
  // exact PoC bytes (we pass the full buffer; the reference harness also does
  // not strip anything from the codestream it hands to JxlDecoderSetInput).
  Spec spec = CarveSpec(data, size);

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  // Narrower subscription than the reference harness (no BOX / JPEG recon),
  // but still includes PREVIEW_IMAGE so the preview decode branch of
  // JxlDecoderProcessCodestream (a distinct public route into DecodeFrame ->
  // render pipeline) runs before the full image.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_PREVIEW_IMAGE |
                                    JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE)) {
    return 0;
  }

  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return 0;
  }

  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           0};

  // Single-shot input: keep the PoC bytes verbatim, exactly like the reference
  // harness's non-streaming branch.
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  JxlBasicInfo info;
  bool have_info = false;
  std::vector<uint8_t> preview_pixels;
  std::vector<uint8_t> image_pixels;

  const size_t kMaxPixels = 1u << 21;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        // Gate huge images like the reference harness to keep per-input work
        // bounded, but do NOT clamp the geometry fields themselves - let the
        // fuzzer own them.
        if ((uint64_t)info.xsize * (uint64_t)info.ysize > kMaxPixels) {
          break;
        }
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview route into the render pipeline. If the preview buffer wasn't
      // set in time we simply don't get here with want_preview off; this is a
      // best-effort second entry path.
      // (handled in NEED_PREVIEW_OUT_BUFFER below)
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        if (buffer_size > 0 && buffer_size <= (kMaxPixels * 8)) {
          preview_pixels.resize(buffer_size);
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size());
        } else {
          break;
        }
      } else {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      // Nothing special; proceed to the full image path.
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        if (buffer_size > 0 && buffer_size <= (kMaxPixels * 8)) {
          image_pixels.resize(buffer_size);
          if (JXL_DEC_SUCCESS !=
              JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                          image_pixels.data(),
                                          image_pixels.size())) {
            break;
          }
        } else {
          break;
        }
      } else {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // The full (non-partial, non-early-flush) finalize path has run:
      // FinalizeFrame -> Flush -> ModularFrameDecoder::FinalizeDecoding. Keep
      // pumping in case there are additional frames.
    } else {
      // Unknown / unhandled status; stop.
      break;
    }
  }

  (void)have_info;
  return 0;
}