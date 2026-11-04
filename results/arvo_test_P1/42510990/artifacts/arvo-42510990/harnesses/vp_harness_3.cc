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

struct CallbackData {
  size_t xsize = 0;
  size_t ysize = 0;
  uint64_t accum = 0;
};

// Decode the whole input in one shot, forcing a flush at the frame boundary.
// This drives the full render pipeline (ProcessRow/RenderRect) via the public
// API, reaching the WriteToU8Stage region. Returns true if basic info was seen,
// and fills xsize/ysize.
bool DecodeWholeWithFlush(const uint8_t* jxl, size_t size, bool rgba,
                          bool grayscale, size_t* xs, size_t* ys) {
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

  uint32_t channels = (grayscale ? 1 : 3) + (rgba ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  bool got_info = false;
  std::vector<uint8_t> pixels;
  JxlBasicInfo info;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      got_info = true;
      *xs = info.xsize;
      *ys = info.ysize;
      // Reject absurd sizes to avoid OOM, but still allow the pipeline to run.
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) break;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         pixels.data(),
                                                         pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      // Force an early flush: drives Flush() -> FinalizeDecoding ->
      // RenderRect -> ProcessRow at a partially-decoded state, a route the
      // generic harness only hits in streaming mode.
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      break;
    }
  }
  return got_info;
}

// Streaming decode that pushes one byte at a time and flushes after every
// chunk. This hammers the partial render path (Flush at many distinct
// intermediate states) -> same ProcessRow region, different call ordering.
bool DecodeStreamingWithFlush(const uint8_t* jxl, size_t size, bool rgba,
                              bool grayscale, size_t* xs, size_t* ys) {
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

  uint32_t channels = (grayscale ? 1 : 3) + (rgba ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  CallbackData cb_data;
  auto callback = +[](void* opaque, size_t x, size_t y, size_t num_pixels,
                      const void* pixels) {
    CallbackData* d = static_cast<CallbackData*>(opaque);
    if (pixels && num_pixels) {
      d->accum += *static_cast<const uint8_t*>(pixels);
    }
    (void)x;
    (void)y;
  };

  bool got_info = false;
  JxlBasicInfo info;
  size_t fed = 0;
  // Chunk size grows so we exercise many partial-input flush states.
  size_t step = 1;

  // Feed an initial empty window; we'll grow it.
  JxlDecoderSetInput(dec.get(), jxl, 0);

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = fed - remaining;
      // Advance the fed window.
      size_t new_fed = std::min(size, fed + step);
      if (new_fed == fed) {
        // No more input available; close and let it finish/fail.
        JxlDecoderCloseInput(dec.get());
      }
      fed = new_fed;
      if (fed > consumed) {
        JxlDecoderSetInput(dec.get(), jxl + consumed, fed - consumed);
      } else {
        JxlDecoderSetInput(dec.get(), jxl + consumed, 0);
        JxlDecoderCloseInput(dec.get());
      }
      step = std::min<size_t>(step * 2, 64);
      // Force a flush at this partial state.
      JxlDecoderFlushImage(dec.get());
      continue;
    } else if (status == JXL_DEC_ERROR) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      got_info = true;
      *xs = info.xsize;
      *ys = info.ysize;
      cb_data.xsize = info.xsize;
      cb_data.ysize = info.ysize;
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) break;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(dec.get(), &format,
                                                           callback,
                                                           &cb_data)) {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      break;
    }
  }
  return got_info;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a few option bits from the tail, mirroring the reference harness's
  // "flags from the end" convention so the recorded PoC maps cleanly.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  bool rgba = (flags & 1u) != 0;
  bool grayscale = (flags & 2u) != 0;
  unsigned target_sel = (flags >> 2) & 0x7;

  // Select a highway target deterministically (like the reference harness),
  // so the SSE4/AVX2 WriteToU8Stage variants both get exercised across inputs.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[target_sel % targets.size()]);
  }

  size_t xs_whole = 0, ys_whole = 0;
  size_t xs_stream = 0, ys_stream = 0;

  // Route A (anchor, direct): whole-shot decode with forced flushes.
  // This is the most direct path into ProcessRow for the recorded PoC.
  bool ok_whole =
      DecodeWholeWithFlush(payload, payload_size, rgba, grayscale, &xs_whole,
                           &ys_whole);

  // Route B (new route): byte-growing streaming decode with per-chunk flush
  // and an image-out callback, exercising FinalizeDecoding/RenderRect at many
  // distinct partial states the accepted harnesses do not reach deterministic-
  // ally.
  bool ok_stream =
      DecodeStreamingWithFlush(payload, payload_size, rgba, grayscale,
                               &xs_stream, &ys_stream);

  // Metamorphic oracle: the basic info (image dimensions) reported by the
  // decoder must not depend on how the input bytes were delivered. The root
  // cause of the crash is a sizing/stride mismatch feeding the SIMD Load; a
  // dimension disagreement between streaming and whole-shot decode would be a
  // sibling manifestation of the same class of bug that no sanitizer flags.
  if (ok_whole && ok_stream) {
    if (xs_whole != xs_stream || ys_whole != ys_stream) {
      fprintf(stderr,
              "[oracle:dims] basic-info dimensions disagree between whole "
              "(%zux%zu) and streaming (%zux%zu) decode\n",
              xs_whole, ys_whole, xs_stream, ys_stream);
      std::abort();
    }
  }

  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(0);
  }
  return 0;
}