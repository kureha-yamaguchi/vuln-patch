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

struct CallbackData {
  size_t xsize = 0;
  size_t ysize = 0;
  volatile uint64_t sink = 0;
};

// Callback used for the streaming/flush image-out path. Also acts as a geometry
// oracle: every reported pixel segment must lie inside the declared image.
void ImageOutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                      const void* pixels) {
  CallbackData* d = static_cast<CallbackData*>(opaque);
  // Oracle: the render pipeline must never emit pixels outside the image it
  // declared via JxlBasicInfo. A correct implementation always satisfies this;
  // a geometry/stride miscompute in RenderRect/ProcessRow would violate it
  // without necessarily tripping ASan.
  if (d->xsize != 0 && d->ysize != 0) {
    if (y >= d->ysize) {
      fprintf(stderr,
              "[oracle:callback-y-oob] y=%zu ysize=%zu\n", y, d->ysize);
      std::abort();
    }
    if (x > d->xsize || num_pixels > d->xsize || x + num_pixels > d->xsize) {
      fprintf(stderr,
              "[oracle:callback-x-oob] x=%zu num=%zu xsize=%zu\n", x,
              num_pixels, d->xsize);
      std::abort();
    }
  }
  if (num_pixels && pixels) {
    d->sink ^= *static_cast<const uint8_t*>(pixels);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Carve a couple of option bits from the tail so mutations can steer the
  // route, but keep the whole buffer as the codestream payload (same
  // bytes-to-API mapping as the reference harness: the input *is* the jxl
  // stream passed to JxlDecoderSetInput).
  const uint8_t opt = data[size - 1];
  const bool want_grayscale = (opt & 1);
  const bool want_alpha = (opt & 2);
  const bool keep_orientation = (opt & 4);
  const bool coalescing = (opt & 8) ? false : true;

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
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  // STREAMING route: feed the codestream in small, growing chunks and attempt
  // incremental flushing. This drives FrameDecoder::Flush() with partially
  // decoded AC-group state (force_draw path) -> ModularFrameDecoder::
  // FinalizeDecoding -> LowMemoryRenderPipeline::RenderRect ->
  // WriteToU8Stage::ProcessRow, a different progression into the crash region
  // than the full-input one-shot harness.
  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool have_info = false;

  CallbackData cb;

  uint32_t channels = (want_grayscale ? 1 : 3) + (want_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  std::vector<uint8_t> image_buffer;
  bool out_set = false;

  // Chunking: start small so that we hit NEED_MORE_INPUT boundaries and can
  // request a flush of the partially-available frame.
  size_t fed = 0;
  // Reserve a few tail bytes as options; everything else is codestream.
  const size_t stream_len = size - 1;

  // Chunk size chosen from the first bytes to let mutations vary granularity.
  size_t chunk = 1 + (static_cast<size_t>(data[0]) | (data[1] << 8)) % 97;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release consumed input, extend the window, and reset input.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      (void)remaining;

      if (fed >= stream_len) {
        // No more data to give; close and let it finish/error out.
        JxlDecoderCloseInput(dec.get());
        // Try one flush before giving up to exercise the force-draw path.
        if (out_set) {
          JxlDecoderFlushImage(dec.get());
        }
        // Re-process once after close.
        status = JxlDecoderProcessInput(dec.get());
        if (status == JXL_DEC_NEED_MORE_INPUT ||
            status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
          break;
        }
        // fall through to handle other statuses below via next loop
        // but to avoid infinite loop, break on repeat.
        break;
      }

      size_t new_fed = std::min(stream_len, fed + chunk);
      // Hand the growing prefix to the decoder.
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetInput(dec.get(), data, new_fed)) {
        break;
      }
      fed = new_fed;

      // Opportunistically flush whenever we have an output buffer set: this is
      // the key sibling route — forcing a partial draw through Flush().
      if (out_set) {
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        cb.xsize = info.xsize;
        cb.ysize = info.ysize;
      }
      continue;
    } else if (status == JXL_DEC_FRAME) {
      // Set up the image-out callback *before* the pixels are produced so that
      // the render pipeline writes through WriteToU8Stage into our callback.
      if (have_info && info.xsize > 0 && info.ysize > 0 &&
          (uint64_t)info.xsize * info.ysize < (1u << 24)) {
        if (JXL_DEC_SUCCESS == JxlDecoderSetImageOutCallback(
                                   dec.get(), &format, ImageOutCallback, &cb)) {
          out_set = true;
        } else {
          // Fall back to a plain buffer so FULL_IMAGE still progresses.
          size_t bufsize = 0;
          if (JXL_DEC_SUCCESS ==
              JxlDecoderImageOutBufferSize(dec.get(), &format, &bufsize)) {
            image_buffer.assign(bufsize, 0);
            if (JXL_DEC_SUCCESS ==
                JxlDecoderSetImageOutBuffer(dec.get(), &format,
                                            image_buffer.data(),
                                            image_buffer.size())) {
              out_set = true;
            }
          }
        }
      }
      continue;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // One frame done. Keep going; there may be more frames.
      continue;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // JXL_DEC_ERROR or any unexpected event: stop.
      break;
    }
  }

  return 0;
}