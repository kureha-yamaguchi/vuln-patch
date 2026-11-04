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

// H2: jxl::FrameDecoder::Flush via the streaming/early-flush path.
//
// Route distinct from the recorded PoC's reference harness: this harness
// explicitly forces streaming chunked input and calls JxlDecoderFlushImage
// repeatedly while the frame is still incomplete, driving
// FinalizeFrame -> Flush -> (force-draw of missing AC groups) ->
// ModularFrameDecoder::FinalizeDecoding -> RenderRect -> ProcessRow.
//
// The whole input (minus the trailing flag dword that the reference target
// consumes) is fed to the decoder unmodified so the recorded PoC remains a
// valid seed. We do NOT clamp frame geometry: the fuzzer owns the frame
// header bytes.

namespace {

// Metamorphic / consistency oracle: once we have basic info and an image-out
// buffer size, the reported dimensions must be internally consistent with the
// requested buffer size for a plain packed format. A correct implementation
// never reports a buffer size that is smaller than width*height*channels for
// an 8-bit single-plane packed output. (We only flag an *under*-report, which
// is the direction that can drive an out-of-bounds write/read downstream.)
void CheckBufferConsistency(const JxlBasicInfo& info, uint32_t channels,
                            size_t reported_size) {
  // Guard against absurd / rejected geometry (library would not have
  // succeeded producing a buffer size at all in those cases).
  if (info.xsize == 0 || info.ysize == 0) return;
  // Compute the minimum bytes a tight 8-bit packed buffer needs.
  // Use 64-bit math to avoid overflow in the comparison itself.
  const uint64_t w = info.xsize;
  const uint64_t h = info.ysize;
  const uint64_t c = channels;
  // Only meaningful for the uint8 path we request below.
  const uint64_t min_bytes = w * h * c;  // 1 byte per sample
  // Avoid false positives on overflow (library computes with real strides).
  if (w != 0 && (min_bytes / w) < (h * c)) return;  // overflow guard
  if (reported_size != 0 && reported_size < min_bytes) {
    fprintf(stderr,
            "[oracle:flush-bufsize] reported out-buffer size %zu < tight "
            "min %llu for %ux%u x%u\n",
            reported_size, (unsigned long long)min_bytes, info.xsize,
            info.ysize, channels);
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Mirror the reference harness's byte/flag mapping so the recorded PoC is a
  // valid seed: it consumes a trailing 4-byte flag dword.
  if (size < 4) return 0;
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t jxl_size = size - 4;
  const uint8_t* jxl = data;

  // Derive a couple of output-shape choices from the flag bits, but force the
  // streaming path on (that is the whole point of this H2 route).
  const bool get_alpha = (flags & 1u) != 0;
  const bool get_grayscale = (flags & 2u) != 0;
  const bool keep_orientation = (flags & 4u) != 0;
  const uint32_t seed = flags ^ (uint32_t)size;

  // Pick a SIMD target the same way the reference harness varies it, so this
  // route can land in different HWY namespaces (SSE4/AVX2/...).
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[seed % targets.size()]);
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }
  // Leave coalescing at default; vary keep_orientation to exercise a
  // slightly different finalize path.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);

  const uint32_t channels =
      (get_grayscale ? 1u : 3u) + (get_alpha ? 1u : 0u);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  // Streaming feed: deliver the codestream in small chunks, and whenever we
  // have an image-out buffer set, call JxlDecoderFlushImage mid-stream to
  // force the early-flush (incomplete AC) path through FrameDecoder::Flush.
  std::mt19937 mt(seed);
  std::exponential_distribution<> dis_streaming(128.0);

  JxlBasicInfo info;
  bool have_info = false;
  bool image_out_set = false;
  std::vector<uint8_t> pixels;
  size_t out_buffer_size = 0;

  size_t fed = 0;  // bytes already made available to the decoder
  // Cap total iterations to keep per-input work bounded.
  int guard_iters = 0;
  const int kMaxIters = 4096;

  for (;;) {
    if (++guard_iters > kMaxIters) break;

    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release whatever is left, grow the available window, and re-set input.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t already_consumed = fed - remaining;
      if (fed >= jxl_size) {
        // No more bytes to give; close and let it finish / error out.
        JxlDecoderCloseInput(dec.get());
        // One more process attempt, then stop looping if still NEED_MORE.
        JxlDecoderStatus s2 = JxlDecoderProcessInput(dec.get());
        if (s2 == JXL_DEC_NEED_MORE_INPUT) break;
        // Try a final flush before giving up on incomplete data.
        if (image_out_set) {
          JxlDecoderFlushImage(dec.get());
        }
        if (s2 == JXL_DEC_SUCCESS || s2 == JXL_DEC_ERROR) break;
        // else: fall through to re-set input below (window already full)
        // Re-feed full window.
        JxlDecoderSetInput(dec.get(), jxl, jxl_size);
        fed = jxl_size;
        continue;
      }
      // Grow window by a random-ish chunk.
      double frac = dis_streaming(mt);
      size_t chunk = (size_t)(frac * (double)jxl_size);
      if (chunk == 0) chunk = 1;
      size_t new_fed = already_consumed + (fed - already_consumed) + chunk;
      if (new_fed <= fed) new_fed = fed + 1;
      if (new_fed > jxl_size) new_fed = jxl_size;
      fed = new_fed;
      JxlDecoderSetInput(dec.get(), jxl, fed);
      // If we have an output buffer, flush mid-stream to drive Flush() with
      // incomplete AC groups.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    }

    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        // Gate on a sane pixel budget so we don't OOM on absurd geometry,
        // but do NOT clamp the geometry the library saw.
        uint64_t npix = (uint64_t)info.xsize * (uint64_t)info.ysize;
        if (npix == 0 || npix > (1u << 22)) {
          // Still let decoding proceed; just skip allocating output.
        }
      }
      continue;
    }

    if (status == JXL_DEC_COLOR_ENCODING) {
      continue;
    }

    if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      JxlDecoderGetFrameHeader(dec.get(), &fh);
      continue;
    }

    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) continue;
      uint64_t npix = (uint64_t)info.xsize * (uint64_t)info.ysize;
      if (npix == 0 || npix > (1u << 22)) {
        // Can't safely allocate; stop.
        break;
      }
      size_t bufsize = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bufsize)) {
        break;
      }
      // Consistency oracle on the reported buffer size vs reported geometry.
      CheckBufferConsistency(info, channels, bufsize);

      out_buffer_size = bufsize;
      pixels.assign(bufsize ? bufsize : 1, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(),
                                 pixels.size())) {
        break;
      }
      image_out_set = true;
      // Immediately attempt an early flush: the AC is typically incomplete at
      // the moment the out buffer is first requested in the streaming path.
      JxlDecoderFlushImage(dec.get());
      continue;
    }

    if (status == JXL_DEC_FULL_IMAGE) {
      // Got a complete frame. Try one more flush (idempotent-ish re-render
      // path) then continue to see if more frames follow.
      if (image_out_set) {
        JxlDecoderFlushImage(dec.get());
      }
      // Re-check consistency after a full decode.
      if (have_info) CheckBufferConsistency(info, channels, out_buffer_size);
      continue;
    }

    if (status == JXL_DEC_SUCCESS) {
      break;
    }

    // JXL_DEC_ERROR or anything unexpected.
    break;
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}