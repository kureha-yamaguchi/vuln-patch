#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <atomic>
#include <algorithm>
#include <mutex>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

namespace {

// Oracle state: the callback records the maximal extents the render pipeline
// actually writes to, so we can compare against the dimensions the decoder
// declared via JxlDecoderGetBasicInfo. A disagreement means ProcessRow/
// RenderRect produced a rect inconsistent with the allocated/declared image
// geometry -- the exact consistency assumption the root cause violates.
struct CallbackOracle {
  size_t declared_xsize = 0;
  size_t declared_ysize = 0;
  std::atomic<size_t> max_x{0};
  std::atomic<size_t> max_y{0};
  std::mutex mu;
};

void RecordCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                    const void* pixels) {
  CallbackOracle* o = static_cast<CallbackOracle*>(opaque);
  if (!pixels && num_pixels) {
    fprintf(stderr, "[oracle:null_pixels] num_pixels=%zu but pixels==null\n",
            num_pixels);
    std::abort();
  }
  // The render pipeline must never emit a segment that steps outside the
  // dimensions the decoder itself declared. Any correct implementation keeps
  // the callback's (x..x+num_pixels, y) strictly inside the declared frame.
  size_t end_x = x + num_pixels;
  if (o->declared_xsize != 0 && o->declared_ysize != 0) {
    if (end_x > o->declared_xsize) {
      fprintf(stderr,
              "[oracle:x_overflow] callback x=%zu num=%zu end=%zu exceeds "
              "declared_xsize=%zu\n",
              x, num_pixels, end_x, o->declared_xsize);
      std::abort();
    }
    if (y >= o->declared_ysize) {
      fprintf(stderr,
              "[oracle:y_overflow] callback y=%zu exceeds declared_ysize=%zu\n",
              y, o->declared_ysize);
      std::abort();
    }
  }
  // Track observed extents for a second cross-check after decode completes.
  size_t prev_x = o->max_x.load();
  while (end_x > prev_x && !o->max_x.compare_exchange_weak(prev_x, end_x)) {
  }
  size_t prev_y = o->max_y.load();
  while (y + 1 > prev_y && !o->max_y.compare_exchange_weak(prev_y, y + 1)) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a few control bits from the tail so libFuzzer can vary options
  // (grayscale / alpha / output type) WITHOUT clamping the geometry fields
  // inside the codestream -- those remain fully owned by the fuzzer's payload.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  bool want_grayscale = (flags & 1u) != 0;
  bool want_alpha = (flags & 2u) != 0;
  uint32_t type_sel = (flags >> 2) & 3u;
  JxlDataType out_type;
  switch (type_sel) {
    case 0: out_type = JXL_TYPE_UINT8; break;
    case 1: out_type = JXL_TYPE_UINT16; break;
    case 2: out_type = JXL_TYPE_FLOAT; break;
    default: out_type = JXL_TYPE_FLOAT16; break;
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  // Keep orientation off so the geometry that reaches the render pipeline is
  // the frame geometry, not post-orientation -- this is a DIFFERENT option
  // combination route than the reference harness's spec-driven choice.
  JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE);
  JxlDecoderSetCoalescing(dec.get(), JXL_TRUE);

  // Feed all input at once; drive the full (non-streaming, non-early-flush)
  // decode so FinalizeFrame -> Flush -> FinalizeDecoding runs along the
  // normal finalize path (H1), not the early-flush force-draw path of the PoC.
  if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), payload, payload_size)) {
    return 0;
  }
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (want_grayscale ? 1u : 3u) + (want_alpha ? 1u : 0u);
  JxlPixelFormat format = {channels, out_type, JXL_NATIVE_ENDIAN, 0};

  CallbackOracle oracle;
  bool callback_set = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT ||
        status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        oracle.declared_xsize = info.xsize;
        oracle.declared_ysize = info.ysize;
        // Guard against pathological (library-rejected) huge images so the
        // harness stays fast; do NOT clamp geometry fields of the codestream,
        // just skip driving pixels for absurd dims.
        uint64_t pixels = static_cast<uint64_t>(info.xsize) *
                          static_cast<uint64_t>(info.ysize);
        if (pixels > (1ull << 24)) {
          // Too large to render under the fuzzer budget; stop here but the
          // header-geometry path has already been exercised.
          break;
        }
      }
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      // Fetching the frame header exercises the per-frame geometry plumbing
      // (a route not driven via the image-out callback path elsewhere).
      JxlDecoderGetFrameHeader(dec.get(), &fh);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      // Validate the declared output buffer size is consistent with the
      // format/dimensions, then install a callback that asserts every emitted
      // segment stays inside the declared frame geometry.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Oracle: the per-row byte stride implied by declared_xsize must not
      // exceed the total reported buffer size divided by at least one row.
      if (oracle.declared_xsize != 0 && oracle.declared_ysize != 0) {
        // Minimum bytes-per-pixel for the chosen format.
        size_t bpp;
        switch (out_type) {
          case JXL_TYPE_UINT8: bpp = channels * 1; break;
          case JXL_TYPE_UINT16: bpp = channels * 2; break;
          case JXL_TYPE_FLOAT16: bpp = channels * 2; break;
          default: bpp = channels * 4; break;
        }
        uint64_t min_needed = static_cast<uint64_t>(bpp) *
                              oracle.declared_xsize * oracle.declared_ysize;
        if (buffer_size < min_needed) {
          fprintf(stderr,
                  "[oracle:buffer_too_small] reported out buffer=%zu < "
                  "declared %zu x %zu x %zu bpp = %llu\n",
                  buffer_size, oracle.declared_xsize, oracle.declared_ysize,
                  bpp, (unsigned long long)min_needed);
          std::abort();
        }
      }
      if (JXL_DEC_SUCCESS == JxlDecoderSetImageOutCallback(
                                 dec.get(), &format, RecordCallback, &oracle)) {
        callback_set = true;
      } else {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // A frame fully rendered. Cross-check: if a callback recorded writes,
      // the maximal extents must match the declared frame geometry exactly
      // (any correct render pipeline fills exactly the declared rectangle).
      if (callback_set && oracle.declared_xsize != 0 &&
          oracle.declared_ysize != 0) {
        size_t mx = oracle.max_x.load();
        size_t my = oracle.max_y.load();
        if (mx > oracle.declared_xsize) {
          fprintf(stderr,
                  "[oracle:final_x] rendered max_x=%zu > declared_xsize=%zu\n",
                  mx, oracle.declared_xsize);
          std::abort();
        }
        if (my > oracle.declared_ysize) {
          fprintf(stderr,
                  "[oracle:final_y] rendered max_y=%zu > declared_ysize=%zu\n",
                  my, oracle.declared_ysize);
          std::abort();
        }
      }
      // Reset per-frame extents for any subsequent frame.
      oracle.max_x.store(0);
      oracle.max_y.store(0);
      // Continue the loop in case of multi-frame streams.
    } else {
      // Unknown / unhandled status; stop.
      break;
    }
  }

  return 0;
}