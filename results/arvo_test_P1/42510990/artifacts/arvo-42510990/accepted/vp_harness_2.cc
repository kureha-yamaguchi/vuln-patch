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
  uint32_t acc = 0;
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CallbackData* d = static_cast<CallbackData*>(opaque);
  // Oracle: a correct callback never reports pixels outside the declared image.
  if (d->xsize && d->ysize) {
    if (y >= d->ysize) {
      fprintf(stderr, "[oracle:callback_y_oob] y=%zu ysize=%zu\n", y, d->ysize);
      std::abort();
    }
    if (x + num_pixels > d->xsize) {
      fprintf(stderr, "[oracle:callback_x_oob] x=%zu n=%zu xsize=%zu\n", x,
              num_pixels, d->xsize);
      std::abort();
    }
  }
  if (num_pixels && pixels) {
    d->acc += *static_cast<const uint8_t*>(pixels);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Carve a few option bits from the tail so mutations can explore the modes,
  // but keep the body as the codestream payload fed to the decoder unchanged
  // (same bytes-to-API mapping as the reference harness: raw (jxl, size)).
  uint8_t optbyte = data[size - 1];
  bool use_callback = optbyte & 1;
  bool get_alpha = optbyte & 2;
  bool get_grayscale = optbyte & 4;
  bool keep_orientation = optbyte & 8;
  // Number of chunks for the streaming feed derived from a byte.
  size_t num_chunks = 1 + (data[size - 2] & 0x1f);

  const uint8_t* jxl = data;
  size_t jxl_size = size;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool have_info = false;

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  std::vector<uint8_t> pixels;
  CallbackData cbdata;
  bool image_out_set = false;
  bool flushed = false;

  // Streaming feed: this is the NEW ROUTE. We feed the codestream in chunks,
  // releasing input between feeds, and attempt a mid-stream FlushImage. That
  // drives FrameDecoder::Flush() with force_draw on partially-decoded AC
  // groups -> LowMemoryRenderPipeline::ProcessBuffers/RenderRect ->
  // WriteToU8Stage::ProcessRow, a path the all-at-once harnesses never take.
  size_t chunk = jxl_size / num_chunks;
  if (chunk == 0) chunk = jxl_size;
  size_t fed = 0;

  // Seed the decoder with a first chunk.
  size_t first = std::min(chunk, jxl_size);
  if (JxlDecoderSetInput(dec.get(), jxl, first) != JXL_DEC_SUCCESS) return 0;
  fed = first;

  for (int iter = 0; iter < 10000; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Attempt an early flush before giving the decoder the rest: this forces
      // a render of currently-available (possibly incomplete) groups.
      if (have_info && image_out_set && !flushed) {
        JxlDecoderFlushImage(dec.get());  // may fail harmlessly if not ready
        flushed = true;
      }
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      // Re-base: unconsumed bytes start at (fed - remaining).
      size_t consumed = fed - remaining;
      if (fed >= jxl_size) {
        // Nothing more to give; close and let it finish/error out.
        JxlDecoderCloseInput(dec.get());
        // Re-provide whatever is unconsumed so the close takes effect.
        if (consumed < jxl_size) {
          JxlDecoderSetInput(dec.get(), jxl + consumed, jxl_size - consumed);
        }
        continue;
      }
      size_t next_end = std::min(fed + chunk, jxl_size);
      fed = next_end;
      if (JxlDecoderSetInput(dec.get(), jxl + consumed, fed - consumed) !=
          JXL_DEC_SUCCESS) {
        break;
      }
      if (fed >= jxl_size) {
        JxlDecoderCloseInput(dec.get());
      }
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) break;
      have_info = true;
      // Metamorphic / sanity oracle: declared dimensions must be consistent
      // with the required output-buffer size for the chosen format.
      if (info.xsize == 0 || info.ysize == 0) {
        // Degenerate; let decoder handle it, don't assert.
      } else if (info.xsize > (1u << 20) || info.ysize > (1u << 20)) {
        // Too large to allocate for fuzzing; stop here.
        break;
      }
      cbdata.xsize = info.xsize;
      cbdata.ysize = info.ysize;
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // Just continue; we don't fetch the ICC.
    } else if (status == JXL_DEC_FRAME) {
      // Set up the output destination once we see a frame.
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
      size_t needed = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
          JXL_DEC_SUCCESS) {
        break;
      }
      // Oracle: for UINT8 the buffer size must be at least xsize*ysize*channels
      // when alignment is 0 (any correct implementation satisfies this).
      uint64_t minimal = (uint64_t)info.xsize * info.ysize * channels;
      if (needed < minimal) {
        fprintf(stderr,
                "[oracle:imageout_size_too_small] needed=%zu minimal=%llu "
                "(x=%u y=%u c=%u)\n",
                needed, (unsigned long long)minimal, info.xsize, info.ysize,
                channels);
        std::abort();
      }
      if (needed > (size_t)(1u << 28)) break;  // cap allocation
      if (use_callback) {
        if (JxlDecoderSetImageOutCallback(dec.get(), &format, OutCallback,
                                          &cbdata) != JXL_DEC_SUCCESS) {
          break;
        }
      } else {
        pixels.resize(needed);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS) {
          break;
        }
      }
      image_out_set = true;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Got a full frame; try one more explicit flush to drive the render
      // pipeline again (re-entrant render of the completed frame).
      JxlDecoderFlushImage(dec.get());
      // Continue to allow additional frames (animation) to drive the pipeline
      // repeatedly.
    } else {
      // Unknown / unhandled status: stop.
      break;
    }
  }

  // Keep the accumulated value observable so it is not optimized away.
  if (cbdata.acc == 0xDEADBEEF) {
    fprintf(stderr, "unreachable\n");
  }

  return 0;
}