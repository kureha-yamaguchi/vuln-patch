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

// This harness drives the exact same bytes the reference djxl_fuzzer feeds to
// the API, but opens a NEW ROUTE into the render-pipeline / FinalizeDecoding
// region by calling JxlDecoderFlushImage early (forcing FrameDecoder::Flush ->
// ModularFrameDecoder::FinalizeDecoding -> LowMemoryRenderPipeline on a
// partially-decoded frame) and then exercising a full second decode pass of
// the SAME input on a freshly-reset decoder (re-entrant use). The reference
// harness does not combine an unconditional early flush with a from-scratch
// re-decode, so the crash stack (and the explored code after the fix) differs.

namespace {

// Run a decode of the whole input, requesting pixel output and performing an
// early FlushImage once per frame to force the render pipeline through the
// partial-frame path (FrameDecoder::Flush -> FinalizeDecoding -> RenderRect).
void DecodeOnce(const uint8_t* data, size_t size, bool rgba, bool grayscale) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }

  // Feed the PoC bytes to the API exactly like the reference harness does:
  // the full (data, size) buffer at once, no prefix, no re-encoding.
  JxlDecoderSetInput(dec.get(), data, size);
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (grayscale ? 1 : 3) + (rgba ? 1 : 0);
  JxlPixelFormat format = {channels, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};

  JxlBasicInfo info;
  std::vector<uint8_t> pixels;
  bool have_info = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      have_info = true;
    } else if (status == JXL_DEC_FRAME) {
      // nothing special needed
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Guard against pathological sizes.
      if (buffer_size > (size_t{1} << 28)) break;
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(),
                                 pixels.size())) {
        break;
      }
      // NEW ROUTE: force an early flush of partially-decoded data, which
      // drives FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
      // LowMemoryRenderPipeline::ProcessBuffers/RenderRect on a frame that may
      // not have all its AC passes yet. The reference harness only flushes in
      // its streaming branch; here we do it unconditionally.
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Another flush after full decode is harmless and keeps re-entering the
      // pipeline path.
      JxlDecoderFlushImage(dec.get());
    } else {
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  // Derive a couple of output-format toggles from the tail bytes, mirroring the
  // spirit of the reference harness's flag carving without altering the
  // codestream bytes handed to the API (we always pass the full (data, size)).
  bool rgba = (data[size - 1] & 1) != 0;
  bool grayscale = (data[size - 1] & 2) != 0;

  // First decode: the anchored path. On the vulnerable build the PoC crashes
  // here inside the render pipeline reached via the early flush.
  DecodeOnce(data, size, rgba, grayscale);

  // Second decode: re-entrant use of the SAME input through a fresh decoder
  // with the opposite output configuration. On the fixed build (where the
  // first decode no longer crashes) this lets the fuzzer explore the region
  // again under a different pixel format / channel count.
  DecodeOnce(data, size, !rgba, grayscale);

  return 0;
}