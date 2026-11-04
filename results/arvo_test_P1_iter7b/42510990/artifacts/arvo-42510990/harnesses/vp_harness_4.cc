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

// H3: drive the PREVIEW-frame decode path through JxlDecoderProcessCodestream.
//
// JxlDecoderProcessCodestream, when JXL_DEC_PREVIEW_IMAGE is subscribed and the
// basic info says have_preview, parses the preview frame header and decodes the
// preview frame via DecodeFrame(..., is_preview=true). That goes through the
// same LowMemoryRenderPipeline / WriteToU8Stage::ProcessRow SIMD Load that the
// original PoC crashed in, but reached along the preview branch rather than the
// full-image / early-Flush branch. The fuzzer owns the preview geometry fields
// (metadata.m.preview.xsize/ysize and the preview frame header), which are
// exactly the frame-dimension / rect-consistency inputs the crash site trusts.
//
// We keep the reference harness's bytes-to-API mapping: (data,size) is handed
// verbatim to JxlDecoderSetInput so the recorded PoC remains a valid seed.

namespace {

// Carve a few control bits from the tail of the input (same spirit as the
// reference harness, which reads flags from the end). This does not re-encode
// the codestream; the whole buffer is still the codestream passed to the
// decoder. We only use the tail bits to vary harness-side options so different
// mutations exercise different option combinations.
uint32_t TailFlags(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  return flags;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  const uint32_t flags = TailFlags(data, size);

  // Harness-side option variation (does NOT alter the codestream bytes).
  const bool keep_orientation = (flags & 1u) != 0;
  const bool get_grayscale = (flags & 2u) != 0;
  const bool get_alpha = (flags & 4u) != 0;
  // Output type/endianness/align are deliberately left in the controllable
  // space so the preview conversion path (ConvertImageInternal) sees varied
  // formats; these interact with the preview rect/xsize arithmetic.
  const JxlDataType out_type =
      static_cast<JxlDataType>(((flags >> 3) & 1u) ? JXL_TYPE_FLOAT
                                                   : JXL_TYPE_UINT8);
  const JxlEndianness out_endian =
      static_cast<JxlEndianness>(((flags >> 4) & 1u) ? JXL_BIG_ENDIAN
                                                     : JXL_LITTLE_ENDIAN);
  const size_t out_align = (flags >> 5) & 0xF;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  // Subscribe ONLY basic info + preview. Deliberately NOT FRAME / FULL_IMAGE:
  // this makes JxlDecoderProcessCodestream take the want_preview branch and
  // decode the preview frame (is_preview=true) rather than skipping it, which
  // is the distinct route for H3.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_PREVIEW_IMAGE)) {
    return 0;
  }

  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }

  // Exercise orientation handling on the preview path too.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);

  // Feed the whole fuzz buffer verbatim as the codestream (keeps PoC valid).
  if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), data, size)) {
    return 0;
  }
  JxlDecoderCloseInput(dec.get());

  const uint32_t channels = (get_grayscale ? 1u : 3u) + (get_alpha ? 1u : 0u);
  JxlPixelFormat format = {channels, out_type, out_endian, out_align};

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool have_info = false;

  std::vector<uint8_t> preview_pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // All input already provided and closed; nothing more to give.
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
      // continue looping
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      // This is the gate right before the preview DecodeFrame produces pixels
      // and the render pipeline runs. Size the buffer exactly as the library
      // reports, then let the preview frame render into it.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }

      // Metamorphic / consistency oracle: the reported preview buffer size must
      // be consistent with the advertised preview geometry. Any correct
      // implementation that reports a size and advertises preview dimensions
      // must size the buffer to at least one byte per channel per pixel of the
      // preview, for the smallest (8-bit) sample type. If the decoder reports a
      // buffer that is impossibly small for its own advertised preview size,
      // that is a self-inconsistency the SIMD Load site would then over-read.
      if (have_info && info.have_preview) {
        const uint64_t px =
            static_cast<uint64_t>(info.preview.xsize) * info.preview.ysize;
        if (px != 0 && info.preview.xsize != 0 && info.preview.ysize != 0) {
          // Minimum plausible bytes: channels * pixels (1 byte/sample floor).
          const uint64_t min_bytes = px * channels;
          if (buffer_size != 0 && buffer_size < min_bytes) {
            fprintf(stderr,
                    "[oracle:preview_bufsize] reported preview buffer %zu < "
                    "min %llu for %ux%u x%u\n",
                    buffer_size,
                    static_cast<unsigned long long>(min_bytes),
                    info.preview.xsize, info.preview.ysize, channels);
            std::abort();
          }
        }
      }

      if (buffer_size == 0) {
        // Nothing to render into; avoid passing a zero-sized buffer pointer.
        break;
      }

      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
      // continue: next ProcessInput call drives DecodeFrame(is_preview=true)
      // -> LowMemoryRenderPipeline -> WriteToU8Stage::ProcessRow -> Load.
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // Preview successfully rendered. Touch the output so it is not optimized
      // away, then we are done with this input.
      volatile uint8_t acc = 0;
      for (size_t i = 0; i < preview_pixels.size(); i += 997) {
        acc ^= preview_pixels[i];
      }
      (void)acc;
      break;
    } else {
      // Any other status (should not occur with our event subscription).
      break;
    }
  }

  return 0;
}