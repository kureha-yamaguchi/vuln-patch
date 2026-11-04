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

// One-shot decode: records whether basic info was obtained and its dimensions.
bool OneShotInfo(const uint8_t* data, size_t size, uint32_t* xs, uint32_t* ys) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return false;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO)) {
    return false;
  }
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());
  for (;;) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec.get());
    if (st == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      *xs = info.xsize;
      *ys = info.ysize;
      return true;
    }
    if (st == JXL_DEC_ERROR || st == JXL_DEC_NEED_MORE_INPUT ||
        st == JXL_DEC_SUCCESS) {
      return false;
    }
    // Any other event shouldn't happen since we only subscribed basic info.
    return false;
  }
}

// Streaming decode driving the frame through Flush() on partial input, which
// routes into FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding and
// the force_draw render-pipeline path touched by the fix.
bool StreamingFlushDecode(const uint8_t* data, size_t size, uint32_t* xs,
                          uint32_t* ys, bool* got_info) {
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

  JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};

  *got_info = false;
  uint32_t x = 0, y = 0;

  std::vector<uint8_t> out_buffer;

  // Feed the input in growing chunks, triggering a Flush() in between so the
  // decoder is forced to draw with partial AC data.
  size_t fed = 0;
  // Chunk granularity: at least 1, grows the available bytes gradually.
  size_t chunk = size / 8 + 1;

  for (;;) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec.get());

    if (st == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      x = info.xsize;
      y = info.ysize;
      *got_info = true;
      // Keep dimensions sane to avoid gigantic allocations.
      if ((uint64_t)x * y > (uint64_t)(1 << 22)) {
        break;
      }
      continue;
    } else if (st == JXL_DEC_NEED_MORE_INPUT) {
      // Attempt an early flush of whatever has been decoded so far.
      // This drives the force_draw path through FinalizeDecoding.
      JxlDecoderFlushImage(dec.get());

      if (fed >= size) {
        // No more bytes to give.
        break;
      }
      // Release previous input (if any) and supply the next, larger prefix.
      JxlDecoderReleaseInput(dec.get());
      size_t next = std::min(size, fed + chunk);
      // We always re-supply from the very beginning up to 'next' because the
      // decoder consumed bytes from the span; use the full remaining span.
      // Simpler and valid: set the span covering [0, next) then advance.
      if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), data, next)) {
        break;
      }
      fed = next;
      if (fed >= size) {
        JxlDecoderCloseInput(dec.get());
      }
      continue;
    } else if (st == JXL_DEC_FRAME) {
      // Try flushing right at the frame boundary too.
      JxlDecoderFlushImage(dec.get());
      continue;
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t needed = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &needed)) {
        break;
      }
      if (needed == 0 || needed > (size_t)(64u << 20)) break;
      out_buffer.assign(needed, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                                         out_buffer.data(),
                                                         out_buffer.size())) {
        break;
      }
      // Force an intermediate draw before all AC groups are in.
      JxlDecoderFlushImage(dec.get());
      continue;
    } else if (st == JXL_DEC_FULL_IMAGE) {
      JxlDecoderFlushImage(dec.get());
      continue;
    } else if (st == JXL_DEC_SUCCESS) {
      break;
    } else if (st == JXL_DEC_ERROR) {
      break;
    } else {
      break;
    }
  }

  *xs = x;
  *ys = y;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Mirror the reference harness byte->API mapping: the raw (data, size) is the
  // codestream/container fed directly to the decoder. We drop the trailing 4
  // "flag" bytes to stay compatible with the recorded PoC shape, but still feed
  // the decoder the leading payload as-is.
  size_t payload = size - 4;
  const uint8_t* p = data;

  // Route 1 (the new route): streaming decode with intermediate Flush() calls,
  // driving FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
  // LowMemoryRenderPipeline force-draw path that the fix touched.
  uint32_t sx = 0, sy = 0;
  bool s_got_info = false;
  StreamingFlushDecode(p, payload, &sx, &sy, &s_got_info);

  // Route 2: plain one-shot basic-info decode, for a metamorphic comparison.
  uint32_t ox = 0, oy = 0;
  bool o_got_info = OneShotInfo(p, payload, &ox, &oy);

  // Metamorphic oracle: if both the streaming and the one-shot decode agreed to
  // parse the header, the reported image dimensions must be identical. Feeding
  // the same bytes through two different input-delivery strategies cannot
  // legitimately change the signalled dimensions.
  if (s_got_info && o_got_info) {
    if (sx != ox || sy != oy) {
      fprintf(stderr,
              "[oracle:dims] streaming vs one-shot basic info mismatch: "
              "stream=%ux%u oneshot=%ux%u\n",
              sx, sy, ox, oy);
      std::abort();
    }
  }

  return 0;
}