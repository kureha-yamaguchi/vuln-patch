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

// Drive a decode of (jxl,size) fully to pixels. keep_orientation/coalescing and
// the streaming+flush behaviour are selectable so different routes into
// FinalizeFrame -> Flush -> FinalizeDecoding -> RenderRect -> ProcessRow get
// exercised. This mirrors the reference djxl_fuzzer DecodeJpegXl byte mapping.
void DriveDecode(const uint8_t* jxl, size_t size, bool keep_orientation,
                 bool coalescing, bool use_flush, uint32_t channels) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);
  JxlDecoderSetCoalescing(dec.get(), coalescing ? JXL_TRUE : JXL_FALSE);

  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  JxlBasicInfo info;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  if (!use_flush) {
    // Non-streaming: feed everything at once (identical to reference path).
    JxlDecoderSetInput(dec.get(), jxl, size);
    JxlDecoderCloseInput(dec.get());

    for (;;) {
      JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
        break;
      } else if (status == JXL_DEC_NEED_MORE_INPUT) {
        break;
      } else if (status == JXL_DEC_BASIC_INFO) {
        if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
        size_t buffer_size;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        preview_pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS != JxlDecoderSetPreviewOutBuffer(
                                   dec.get(), &format, preview_pixels.data(),
                                   preview_pixels.size())) {
          break;
        }
      } else if (status == JXL_DEC_PREVIEW_IMAGE) {
        // consumed
      } else if (status == JXL_DEC_FRAME) {
        // frame header available
      } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        size_t buffer_size;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
          break;
        }
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                   dec.get(), &format, pixels.data(),
                                   pixels.size())) {
          break;
        }
      } else if (status == JXL_DEC_FULL_IMAGE) {
        // image done
      } else {
        break;
      }
    }
    return;
  }

  // Streaming + progressive Flush route: feed bytes in growing chunks and call
  // JxlDecoderFlushImage once an output buffer is set. This drives the
  // early-Flush path (FrameDecoder::Flush with incomplete AC groups) into
  // FinalizeDecoding -> RenderRect -> ProcessRow, a distinct route from the
  // full non-streaming decode above.
  size_t fed = 0;
  bool have_out_buffer = false;
  bool flushed = false;
  // Chunking step: non-trivial so we land mid-frame for a Flush.
  size_t step = size / 3;
  if (step == 0) step = 1;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Attempt a flush on partially-decoded data before feeding more.
      if (have_out_buffer && !flushed) {
        JxlDecoderFlushImage(dec.get());  // exercises early Flush route
        flushed = true;
      }
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      size_t consumed = (fed > remaining) ? (fed - remaining) : 0;
      if (fed >= size) {
        JxlDecoderCloseInput(dec.get());
        // Continue processing closed input once.
        status = JxlDecoderProcessInput(dec.get());
        if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) break;
        if (status == JXL_DEC_NEED_MORE_INPUT) break;
        // fall through to handle whatever event came back
      } else {
        size_t next = fed + step;
        if (next > size) next = size;
        // Re-set input starting from already consumed position.
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetInput(dec.get(), jxl + consumed, next - consumed)) {
          break;
        }
        fed = next;
        continue;
      }
    }

    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetPreviewOutBuffer(
                                 dec.get(), &format, preview_pixels.data(),
                                 preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      // consumed
    } else if (status == JXL_DEC_FRAME) {
      // frame header
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(),
                                 pixels.size())) {
        break;
      }
      have_out_buffer = true;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // image done
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness byte mapping EXACTLY: last 4 bytes are flags,
  // the rest is the jxl codestream payload fed to the decoder.
  if (size < 4) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t jxl_size = size - 4;
  const uint8_t* jxl = data;

  // Carve controlling fields from the flags WITHOUT clamping to "safe" values;
  // give libFuzzer the whole range of these option bits.
  bool get_alpha = (flags & 1u) != 0;
  bool get_grayscale = (flags & 2u) != 0;
  bool keep_orientation = (flags & 4u) != 0;
  bool coalescing = (flags & 8u) != 0;
  // SIMD target selection, same spirit as the reference harness.
  uint32_t target_sel = (flags >> 4) & 0xff;

  uint32_t channels = (get_grayscale ? 1u : 3u) + (get_alpha ? 1u : 0u);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[target_sel % targets.size()]);
  }

  // Route A: full non-streaming decode (anchors the recorded PoC exactly as the
  // reference harness does, driving FinalizeFrame -> Flush -> FinalizeDecoding
  // -> RenderRect -> ProcessRow).
  DriveDecode(jxl, jxl_size, keep_orientation, coalescing,
              /*use_flush=*/false, channels);

  // Route B (NEW): streaming + progressive JxlDecoderFlushImage. This drives
  // the early/partial Flush path (incomplete AC groups) through the same
  // render-pipeline geometry assumptions that RenderRect/ProcessRow make, but
  // via a distinct code path and option set (keep_orientation toggled). On the
  // fixed build, where route A no longer crashes, the fuzzer gets to explore
  // this route from the same anchored bytes.
  DriveDecode(jxl, jxl_size, !keep_orientation, coalescing,
              /*use_flush=*/true, channels);

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}