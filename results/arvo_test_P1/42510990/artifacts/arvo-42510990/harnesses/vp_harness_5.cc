#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <algorithm>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

// Run a full decode to pixels. Returns true if a full image was produced,
// filling *out_pixels / *out_xsize / *out_ysize. Drives streaming + flush to
// reach the render pipeline (Flush -> FinalizeDecoding -> RenderRect ->
// ProcessRow -> Load) along the force-draw path.
bool DecodeOnce(const uint8_t* jxl, size_t size, bool streaming,
                bool use_flush, uint32_t channels,
                std::vector<uint8_t>* out_pixels, size_t* out_xsize,
                size_t* out_ysize) {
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

  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};
  JxlBasicInfo info;
  bool got_info = false;

  // For the non-streaming case, set all input at once up front.
  size_t fed = 0;
  if (!streaming) {
    JxlDecoderSetInput(dec.get(), jxl, size);
    JxlDecoderCloseInput(dec.get());
    fed = size;
  }

  // Streaming chunk size: feed in increasing portions.
  size_t chunk = size / 4 + 1;

  bool did_flush = false;
  bool got_full = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return got_full;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (!streaming) {
        // Shouldn't happen since all input set; bail.
        return got_full;
      }
      // Release what remains, then feed more.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = (fed - remaining);
      // next window
      size_t next = std::min(size, consumed + chunk + remaining);
      if (next <= fed && fed >= size) {
        // Nothing more to give.
        JxlDecoderCloseInput(dec.get());
        // One more process to flush out error/end.
        JxlDecoderProcessInput(dec.get());
        return got_full;
      }
      fed = next;
      JxlDecoderSetInput(dec.get(), jxl + consumed, fed - consumed);
      if (fed >= size) {
        JxlDecoderCloseInput(dec.get());
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return got_full;
      }
      // Avoid absurd allocations.
      if (info.xsize == 0 || info.ysize == 0) return got_full;
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) return got_full;
      got_info = true;
    } else if (status == JXL_DEC_FRAME) {
      // Nothing special.
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!got_info) return got_full;
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return got_full;
      }
      out_pixels->assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, out_pixels->data(),
                                      out_pixels->size())) {
        return got_full;
      }
      *out_xsize = info.xsize;
      *out_ysize = info.ysize;

      // Force the render-pipeline flush path: this drives Flush() ->
      // ModularFrameDecoder::FinalizeDecoding -> RenderRect -> ProcessRow
      // -> Load before all AC is available.
      if (use_flush && !did_flush) {
        JxlDecoderFlushImage(dec.get());
        did_flush = true;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      got_full = true;
      // Keep going in case more frames arrive; but for our purposes one frame
      // is enough.
    } else if (status == JXL_DEC_SUCCESS) {
      return got_full;
    } else {
      // Unknown / unhandled event.
      return got_full;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Carve a few control bits from the tail so the PoC's leading bytes (the
  // actual codestream) stay intact as the decoder input, matching the
  // reference harness's bytes-to-API mapping.
  uint8_t ctrl = data[size - 1];
  size_t payload_size = size - 1;

  bool get_alpha = (ctrl & 1);
  // Alternate the SIMD target selection, exactly like the reference harness,
  // so mutations explore different HWY code paths into Load().
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    size_t idx = (ctrl >> 1) % targets.size();
    hwy::SetSupportedTargetsForTest(targets[idx]);
  }

  uint32_t channels = 3 + (get_alpha ? 1 : 0);

  // Route A: streaming + forced early Flush (force-draw render path).
  std::vector<uint8_t> px_a;
  size_t xa = 0, ya = 0;
  bool ok_a =
      DecodeOnce(data, payload_size, /*streaming=*/true, /*use_flush=*/true,
                 channels, &px_a, &xa, &ya);

  // Route B: non-streaming, no forced flush (normal completion path).
  std::vector<uint8_t> px_b;
  size_t xb = 0, yb = 0;
  bool ok_b =
      DecodeOnce(data, payload_size, /*streaming=*/false, /*use_flush=*/false,
                 channels, &px_b, &xb, &yb);

  // Metamorphic oracle: the same bytes decoded via two distinct driving
  // schedules (streaming+flush vs. one-shot) must agree on image dimensions
  // and on the final pixel output. A correct implementation's force-draw /
  // flush path, once the frame is fully decoded, must converge to the same
  // result as the plain path. A divergence here indicates the render pipeline
  // produced different / corrupted output along the flush route -- the same
  // region as the known SEGV, caught even when it does not crash.
  if (ok_a && ok_b) {
    if (xa != xb || ya != yb) {
      fprintf(stderr,
              "[oracle:flush-dim] streaming+flush %zux%zu != one-shot %zux%zu\n",
              xa, ya, xb, yb);
      std::abort();
    }
    if (px_a.size() == px_b.size() && !px_a.empty()) {
      if (memcmp(px_a.data(), px_b.data(), px_a.size()) != 0) {
        fprintf(stderr,
                "[oracle:flush-pixels] flush route output differs from "
                "one-shot route for identical input (%zu bytes)\n",
                px_a.size());
        std::abort();
      }
    }
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}