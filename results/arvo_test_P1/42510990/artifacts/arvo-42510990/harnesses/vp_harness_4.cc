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

// Streaming + progressive-flush route into the LowMemoryRenderPipeline /
// WriteToU8Stage region. The accepted harnesses feed the whole input at once;
// this one feeds it in growing chunks and calls JxlDecoderFlushImage() as soon
// as an output buffer is set, which drives FrameDecoder::Flush() ->
// ModularFrameDecoder::FinalizeDecoding -> LowMemoryRenderPipeline::
// ProcessBuffers -> RenderRect -> WriteToU8Stage::ProcessRow along a path the
// one-shot harnesses never take.

namespace {

// Oracle: a correct decoder's reported image-out buffer size for an 8-bit RGBA
// format must be exactly xsize*ysize*channels (stride == xsize*channels, 1
// byte per sample). A mismatch means the pipeline and the declared dimensions
// disagree -- the same class of inconsistency that lets ProcessRow walk off the
// end of a row.
void CheckOutputSizeConsistency(JxlDecoder* dec, const JxlBasicInfo& info,
                                const JxlPixelFormat& format) {
  size_t buf_size = 0;
  if (JxlDecoderImageOutBufferSize(dec, &format, &buf_size) != JXL_DEC_SUCCESS) {
    return;
  }
  // Only reason about 8-bit (1 byte/sample), align 0, which we request below.
  if (format.data_type != JXL_TYPE_UINT8 || format.align != 0) return;

  // Guard against overflow before multiplying.
  uint64_t w = info.xsize;
  uint64_t h = info.ysize;
  uint64_t c = format.num_channels;
  if (w == 0 || h == 0 || c == 0) return;
  if (w > (1u << 20) || h > (1u << 20)) return;  // reject absurd dims

  uint64_t expected = w * h * c;
  if (expected != buf_size) {
    fprintf(stderr,
            "[oracle:outbufsize] image-out buffer %zu != w*h*c %llu "
            "(w=%u h=%u c=%u)\n",
            buf_size, (unsigned long long)expected, info.xsize, info.ysize,
            (unsigned)format.num_channels);
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // Carve a couple of control bytes from the tail so the main payload mapping
  // stays byte-for-byte identical to the reference harness (the PoC remains a
  // valid seed). We take 2 bytes of flags off the end.
  uint8_t ctrl0 = data[size - 1];
  uint8_t ctrl1 = data[size - 2];
  size_t jxl_size = size - 2;
  const uint8_t* jxl = data;

  bool use_alpha = ctrl0 & 1;
  bool use_gray = (ctrl0 >> 1) & 1;
  bool keep_orientation = (ctrl0 >> 2) & 1;
  bool coalescing = ((ctrl0 >> 3) & 1) != 0;
  // Chunk granularity for streaming.
  size_t chunk_step = 1 + (static_cast<size_t>(ctrl1) * 4 + 1);

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  uint32_t channels = (use_gray ? 1 : 3) + (use_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  JxlBasicInfo info;
  bool have_info = false;
  bool out_buffer_set = false;
  std::vector<uint8_t> pixels;

  // Streaming feed: present the input in growing prefixes so the decoder sees
  // NEED_MORE_INPUT repeatedly, exercising the progressive-flush path.
  size_t fed = 0;
  bool closed = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (fed >= jxl_size) {
        if (!closed) {
          JxlDecoderCloseInput(dec.get());
          closed = true;
          continue;
        }
        break;  // truly out of input
      }
      // Release whatever we had, then advance the window.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      // remaining bytes were not consumed; re-present from (fed - remaining).
      size_t consumed_base = fed - remaining;
      size_t new_fed = std::min(jxl_size, consumed_base + chunk_step);
      if (new_fed <= consumed_base) {
        new_fed = std::min(jxl_size, consumed_base + 1);
      }
      fed = new_fed;
      if (JxlDecoderSetInput(dec.get(), jxl + consumed_base,
                             fed - consumed_base) != JXL_DEC_SUCCESS) {
        break;
      }
      if (fed >= jxl_size && !closed) {
        JxlDecoderCloseInput(dec.get());
        closed = true;
      }
      continue;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec.get(), &info) == JXL_DEC_SUCCESS) {
        have_info = true;
      }
      continue;
    } else if (status == JXL_DEC_FRAME) {
      // Nothing special; continue to image out.
      continue;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
      CheckOutputSizeConsistency(dec.get(), info, format);
      size_t buf_size = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size) !=
          JXL_DEC_SUCCESS) {
        break;
      }
      if (buf_size == 0 || buf_size > (size_t{1} << 28)) break;
      pixels.assign(buf_size, 0);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        break;
      }
      out_buffer_set = true;
      // Progressive flush: force the render pipeline to run on whatever is
      // decoded so far -- this is the anchored route into WriteToU8Stage.
      JxlDecoderFlushImage(dec.get());
      continue;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Re-flush once more after a full frame to exercise re-entrant render.
      if (out_buffer_set) JxlDecoderFlushImage(dec.get());
      continue;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else {
      // JXL_DEC_ERROR or anything else.
      break;
    }
  }

  // Keep pixels referenced.
  if (!pixels.empty()) {
    volatile uint8_t sink = pixels[0] ^ pixels[pixels.size() - 1];
    (void)sink;
  }

  return 0;
}