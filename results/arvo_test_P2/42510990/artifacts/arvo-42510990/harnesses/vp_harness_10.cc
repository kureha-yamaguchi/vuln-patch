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

struct BasicResult {
  bool got_info = false;
  uint32_t xsize = 0;
  uint32_t ysize = 0;
};

// One-shot decode: reference-style path, used only to extract basic info for
// the metamorphic comparison.
BasicResult DecodeOneShot(const uint8_t* jxl, size_t size,
                          JxlParallelRunner runner_fn, void* runner) {
  BasicResult res;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return res;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return res;
  }
  if (runner_fn) {
    JxlDecoderSetParallelRunner(dec.get(), runner_fn, runner);
  }
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) break;
    if (status == JXL_DEC_SUCCESS) break;
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        res.got_info = true;
        res.xsize = info.xsize;
        res.ysize = info.ysize;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};
      size_t bufsize = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bufsize)) {
        break;
      }
      if (bufsize > (1u << 28)) break;
      pixels.resize(bufsize);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(), bufsize)) {
        break;
      }
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_FRAME) {
      // keep going
    } else {
      break;
    }
  }
  return res;
}

// Streaming decode that interleaves JxlDecoderFlushImage() calls while the
// frame is only partially available. This forces FrameDecoder::Flush() /
// ModularFrameDecoder::FinalizeDecoding() to run with force_draw on an
// incomplete frame -- the exact force_draw / should_run_pipeline path the fix
// touched -- which the one-shot harnesses never exercise during streaming.
BasicResult DecodeStreamingWithFlush(const uint8_t* jxl, size_t size,
                                     JxlParallelRunner runner_fn, void* runner,
                                     size_t chunk) {
  BasicResult res;
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return res;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return res;
  }
  if (runner_fn) {
    JxlDecoderSetParallelRunner(dec.get(), runner_fn, runner);
  }
  // Coalescing off exercises a different render-pipeline configuration path.
  JxlDecoderSetCoalescing(dec.get(), JXL_FALSE);
  JxlDecoderSetRenderSpotcolors(dec.get(), JXL_TRUE);

  if (chunk == 0) chunk = 1;

  std::vector<uint8_t> pixels;
  bool have_out_buffer = false;
  bool image_buffer_set = false;

  size_t fed = 0;
  size_t next_grow = chunk;
  // Prime with first chunk.
  size_t avail = std::min(next_grow, size);
  JxlDecoderSetInput(dec.get(), jxl, avail);
  fed = avail;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Attempt a mid-stream flush before supplying more data; this drives the
      // force_draw path through FinalizeDecoding on an incomplete frame.
      if (image_buffer_set) {
        (void)JxlDecoderFlushImage(dec.get());
      }
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = fed - remaining;
      if (fed >= size) {
        // No more data to give.
        JxlDecoderCloseInput(dec.get());
        // One more process to let it finalize/error out.
        status = JxlDecoderProcessInput(dec.get());
        if (status != JXL_DEC_SUCCESS &&
            status != JXL_DEC_FULL_IMAGE) {
          break;
        }
        if (status == JXL_DEC_SUCCESS) break;
        // fall through loop again for FULL_IMAGE handling
        continue;
      }
      next_grow += chunk;
      size_t new_avail = std::min(next_grow, size);
      if (new_avail <= consumed) new_avail = std::min(consumed + 1, size);
      JxlDecoderSetInput(dec.get(), jxl + consumed, new_avail - consumed);
      fed = new_avail;
      continue;
    }

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) break;

    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        res.got_info = true;
        res.xsize = info.xsize;
        res.ysize = info.ysize;
      }
    } else if (status == JXL_DEC_FRAME) {
      // continue to image out buffer
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      JxlPixelFormat format = {4, JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, 0};
      size_t bufsize = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &bufsize)) {
        break;
      }
      if (bufsize > (1u << 28)) break;
      pixels.assign(bufsize, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(), bufsize)) {
        break;
      }
      have_out_buffer = true;
      image_buffer_set = true;
      // Trigger an immediate flush right after setting the buffer, before the
      // full frame is available: exercises Flush()->ProcessACGroup(force_draw)
      // ->FinalizeDecoding on a partial frame.
      (void)JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      if (have_out_buffer) {
        (void)JxlDecoderFlushImage(dec.get());
      }
      // keep decoding further frames if any
    } else {
      break;
    }
  }
  return res;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve a chunk size from the trailing bytes (mirrors the reference fuzzer's
  // habit of pulling control flags from the tail), leaving the leading bytes as
  // the untouched JXL payload so the recorded PoC maps straight through.
  uint32_t tail = 0;
  memcpy(&tail, data + size - 4, 4);
  size_t payload_size = size - 4;
  if (payload_size == 0) return 0;

  const uint8_t* jxl = data;

  // Chunk size in [1, payload_size], derived from the fuzzer-controlled tail.
  size_t chunk = (tail % payload_size) + 1;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);
  JxlParallelRunner runner_fn =
      runner ? JxlThreadParallelRunner : nullptr;
  void* runner_ptr = runner ? runner.get() : nullptr;

  // NEW ROUTE: streaming decode with mid-frame flushes, driving the force_draw
  // FinalizeDecoding / render-pipeline path the fix touched.
  BasicResult streamed =
      DecodeStreamingWithFlush(jxl, payload_size, runner_fn, runner_ptr, chunk);

  // Reference-style one-shot decode for the metamorphic comparison.
  BasicResult oneshot =
      DecodeOneShot(jxl, payload_size, runner_fn, runner_ptr);

  // Metamorphic oracle: both decode paths parse the same codestream, so when
  // both successfully read basic info they must agree on image dimensions.
  // Any disagreement means one input-feeding path corrupted header state --
  // a wrong-output bug no sanitizer would catch.
  if (streamed.got_info && oneshot.got_info) {
    if (streamed.xsize != oneshot.xsize ||
        streamed.ysize != oneshot.ysize) {
      fprintf(stderr,
              "[oracle:basicinfo-mismatch] streaming=(%u,%u) oneshot=(%u,%u)\n",
              streamed.xsize, streamed.ysize, oneshot.xsize, oneshot.ysize);
      std::abort();
    }
  }

  return 0;
}