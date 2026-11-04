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

// Run a full decode of the given bytes, requesting image output so the render
// pipeline (RenderRect / ProcessRow) is actually driven. This keeps the
// reference harness's byte-to-API mapping: the WHOLE (data,size) buffer is
// handed to JxlDecoderSetInput verbatim, no prefix consumed, no re-encoding.
void RunFullDecode(const uint8_t* jxl, size_t size, bool keep_orientation,
                   bool coalescing, uint32_t channels) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;

  const size_t kMaxPixels = 1 << 21;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS ||
        status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      if ((uint64_t)info.xsize * info.ysize > kMaxPixels) break;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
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
    } else if (status == JXL_DEC_FRAME) {
      // nothing special
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // keep looping to catch multi-frame
    } else {
      break;
    }
  }
}

// NEW ROUTE: progressive / streaming decode that triggers an EARLY FLUSH
// (JxlDecoderFlushImage) before the frame is fully decoded. This drives
// FrameDecoder::Flush() -> ModularFrameDecoder::FinalizeDecoding() ->
// LowMemoryRenderPipeline::ProcessBuffers() -> RenderRect() on a
// partially-decoded frame, where decoded_passes_per_ac_group_ is incomplete
// and the computed group rects / xsize may not match the allocated storage.
// The reference harness only reaches this path via a heuristic mid-stream
// flush; here we force it deterministically on the SAME verbatim PoC bytes.
void RunStreamingFlush(const uint8_t* jxl, size_t size, bool keep_orientation,
                       bool coalescing, uint32_t channels) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;

  const size_t kMaxPixels = 1 << 21;

  // Feed the input in growing chunks; after each chunk, if we already have an
  // output buffer set, force a flush to render whatever is partially decoded.
  size_t fed = 0;
  bool image_out_set = false;
  bool have_info = false;

  // Choose a chunk granularity derived from input size; keep it small so we
  // get multiple flush opportunities mid-frame.
  size_t chunk = size / 8;
  if (chunk == 0) chunk = 1;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release consumed input, then feed more.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t already_consumed = (fed - remaining);
      (void)already_consumed;
      if (fed >= size) {
        // All input fed and consumed; close to let the decoder finalize.
        JxlDecoderCloseInput(dec.get());
      } else {
        size_t next = std::min(size, fed + chunk);
        // Set input covering from (size - remaining) ... but the simplest and
        // correct form the API supports here: give it the growing prefix from
        // the point it has not consumed. We re-provide the whole prefix [0,next)
        // minus what it consumed. Easiest: provide remaining+new bytes.
        size_t start = size - remaining > fed ? fed : (fed - remaining);
        (void)start;
        // Provide the unconsumed tail plus newly available bytes.
        size_t avail_begin = fed - remaining;
        JxlDecoderSetInput(dec.get(), jxl + avail_begin, next - avail_begin);
        fed = next;
      }
      // After feeding, if we have an output buffer, force an early flush to
      // drive the render pipeline on the partial frame.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      if ((uint64_t)info.xsize * info.ysize > kMaxPixels) break;
      have_info = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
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
      image_out_set = true;
      // Immediately attempt a flush of the (so far) partially decoded frame.
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FRAME) {
      (void)have_info;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Continue; attempt another flush for subsequent frames.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a few option bits from the TAIL of the input (same spirit as the
  // reference harness, which reads its flags from the last 4 bytes). We do NOT
  // consume these from the codestream handed to the decoder: the reference
  // harness feeds the codestream bytes [0, size-4) to the API after stripping
  // the trailing 4 flag bytes. Mirror that exactly so the recorded PoC maps to
  // the API the same way.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t cs_size = size - 4;
  const uint8_t* cs = data;

  bool keep_orientation = (flags & 1u) != 0;
  bool coalescing = ((flags >> 1) & 1u) != 0;
  bool grayscale = ((flags >> 2) & 1u) != 0;
  bool alpha = ((flags >> 3) & 1u) != 0;
  bool do_streaming = ((flags >> 4) & 1u) != 0;

  uint32_t channels = (grayscale ? 1u : 3u) + (alpha ? 1u : 0u);

  // Pin the SIMD target deterministically from a flag bit so mutations can
  // explore different vectorized ProcessRow / Load implementations.
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    size_t ti = (flags >> 5) % targets.size();
    hwy::SetSupportedTargetsForTest(targets[ti]);
  }

  if (cs_size == 0) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  // Primary anchor route: full decode driving the render pipeline. This keeps
  // the exact byte-to-API mapping the reference harness uses for the PoC
  // (whole codestream buffer handed to JxlDecoderSetInput verbatim), so the
  // recorded PoC remains a valid seed that reaches RenderRect/ProcessRow.
  RunFullDecode(cs, cs_size, keep_orientation, coalescing, channels);

  // New route: deterministic early-flush streaming decode of the SAME bytes,
  // forcing FrameDecoder::Flush on a partially decoded frame. This exercises
  // the incomplete-pass code path into FinalizeDecoding -> ProcessBuffers ->
  // RenderRect that the non-streaming full decode does not take.
  if (do_streaming) {
    RunStreamingFlush(cs, cs_size, keep_orientation, coalescing, channels);
  } else {
    // Always exercise the flush route at least on half the inputs so mutation
    // doesn't need to find the streaming flag bit to reach it.
    RunStreamingFlush(cs, cs_size, !keep_orientation, coalescing, channels);
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}