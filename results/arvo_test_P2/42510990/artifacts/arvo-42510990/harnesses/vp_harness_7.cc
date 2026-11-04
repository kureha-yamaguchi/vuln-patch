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

// One full decode pass, returning whether a full image was produced and the
// decoded pixel bytes plus dimensions. Drives the input through the public
// decoder into the render pipeline region (Flush -> FinalizeDecoding ->
// LowMemoryRenderPipeline::ProcessBuffers -> RenderRect -> WriteToU8Stage).
bool DecodeOnce(const uint8_t* jxl, size_t size, bool unpremul_alpha,
                bool with_flush, std::vector<uint8_t>* out_pixels,
                uint32_t* out_xsize, uint32_t* out_ysize) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return false;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  // Take a distinct option path into the region (not in the accepted list).
  JxlDecoderSetUnpremultiplyAlpha(dec.get(), unpremul_alpha ? JXL_TRUE
                                                            : JXL_FALSE);
  JxlDecoderSetRenderSpotcolors(dec.get(), JXL_TRUE);

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  // Fixed 8-bit RGBA output to exercise WriteToU8Stage with alpha.
  JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};

  JxlBasicInfo info;
  bool have_info = false;
  bool produced_full = false;
  std::vector<uint8_t> pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        break;
      }
      have_info = true;
      // Bail on absurd sizes to avoid OOM (not a correctness check).
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      // nothing special
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      pixels.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        break;
      }
      // Alternative route into Flush()/FinalizeDecoding(): request a flush of
      // partially-decoded data before the frame is fully processed. This drives
      // FrameDecoder::Flush() -> ModularFrameDecoder::FinalizeDecoding() ->
      // the render pipeline on possibly-incomplete input, the exact region the
      // fix hardened.
      if (with_flush) {
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      produced_full = true;
      // Keep going in case there are more frames; but one frame is enough.
    } else {
      // Unknown / unhandled status.
      break;
    }
  }

  if (have_info) {
    *out_xsize = info.xsize;
    *out_ysize = info.ysize;
  } else {
    *out_xsize = 0;
    *out_ysize = 0;
  }
  if (produced_full) {
    *out_pixels = std::move(pixels);
  } else {
    out_pixels->clear();
  }
  return produced_full;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Mirror the reference harness's byte-to-API mapping: the whole buffer
  // (minus the trailing 4 flag bytes that the reference harness peels off) is
  // fed verbatim to the decoder. We keep the PoC bytes flowing to the API in
  // the same shape so the seeded PoC still drives the region.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t jxl_size = size - 4;
  const uint8_t* jxl = data;

  bool unpremul = (flags & 1) != 0;

  // First decode: a flush-driven path into Flush()/FinalizeDecoding().
  std::vector<uint8_t> pixels_a;
  uint32_t xa = 0, ya = 0;
  bool ok_a =
      DecodeOnce(jxl, jxl_size, unpremul, /*with_flush=*/true, &pixels_a,
                 &xa, &ya);

  // Second decode: a clean full-frame path, same bytes, same output format.
  std::vector<uint8_t> pixels_b;
  uint32_t xb = 0, yb = 0;
  bool ok_b =
      DecodeOnce(jxl, jxl_size, unpremul, /*with_flush=*/false, &pixels_b,
                 &xb, &yb);

  // Metamorphic / determinism oracle:
  // If both decodes produced a full image from the identical input, they must
  // agree on dimensions and (for the non-flush, authoritative path) on pixel
  // data size. A disagreement that is not a crash indicates the render pipeline
  // produced inconsistent output for identical input — a correctness bug the
  // sanitizer cannot see. Guard carefully so we never report on inputs the
  // library rejected or decoded only partially.
  if (ok_a && ok_b) {
    if (xa != xb || ya != yb) {
      fprintf(stderr,
              "[oracle:determinism] dimension mismatch between two decodes of "
              "identical input: (%u x %u) vs (%u x %u)\n",
              xa, ya, xb, yb);
      std::abort();
    }
    // Both buffers were sized from JxlDecoderImageOutBufferSize for the same
    // format and (now-verified-equal) dimensions, so they must have equal size.
    if (!pixels_a.empty() && !pixels_b.empty() &&
        pixels_a.size() != pixels_b.size()) {
      fprintf(stderr,
              "[oracle:determinism] output buffer size mismatch for identical "
              "input: %zu vs %zu\n",
              pixels_a.size(), pixels_b.size());
      std::abort();
    }
  }

  return 0;
}