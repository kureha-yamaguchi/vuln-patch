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

// This harness opens a NEW route into the LowMemoryRenderPipeline /
// FinalizeDecoding region by driving the decoder in STREAMING mode and
// forcing an early JxlDecoderFlushImage() while the frame is still only
// partially supplied.  That exercises FrameDecoder::Flush()'s force-draw
// path (decoded_passes_per_ac_group_ incomplete) feeding the modular image
// into ProcessRow with frame-geometry that the completed-decode path never
// produces -- the same root-cause assumption (row buffer lane-width padded,
// rect consistent with allocated storage) as the recorded crash, reached
// through a different call path than the reference harness's one-shot decode.
//
// The reference harness's byte-to-API mapping for the PoC is preserved
// exactly: (data, size) is fed as the codestream, with no prefix consumed
// and no re-encoding.  We only vary HOW the bytes are delivered (chunked +
// flush) so the PoC remains a valid crashing seed while the route differs.

namespace {

void DrainEvents(JxlDecoder* dec, std::vector<uint8_t>& out_buf,
                 bool& flushed_once) {
  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec);
    if (status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    } else if (status == JXL_DEC_BASIC_INFO) {
      // nothing special needed to keep progressing
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // skip
    } else if (status == JXL_DEC_FRAME) {
      // ready to request image output
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec, &info)) return;
      JxlPixelFormat format = {3, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec, &format, &buffer_size)) {
        return;
      }
      // Guard pathological sizes to keep the fuzzer fast.
      if (buffer_size == 0 || buffer_size > (size_t)1 << 28) return;
      out_buf.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(dec, &format,
                                                         out_buf.data(),
                                                         out_buf.size())) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // frame produced
    } else if (status == JXL_DEC_SUCCESS) {
      return;
    } else {
      // error or unhandled event
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }

  // Keep orientation off (default) and coalescing on to drive the normal
  // render-pipeline path; these match the reference harness's defaults for
  // the PoC's flag space often enough to keep it a valid seed.
  (void)JxlDecoderSetCoalescing(dec.get(), JXL_TRUE);

  // Stream the exact PoC bytes in chunks, flushing partway -- this is the
  // distinguishing route.  We never consume a prefix and never re-encode:
  // the concatenation of all chunks is exactly (data, size).
  std::vector<uint8_t> out_buf;
  bool flushed_once = false;

  // Choose a chunk size that forces several NEED_MORE_INPUT boundaries, so
  // the decoder enters a partially-decoded state at which we attempt a flush.
  size_t chunk = size / 8;
  if (chunk == 0) chunk = 1;

  size_t pos = 0;
  bool did_mid_flush = false;
  while (pos < size) {
    size_t remaining = size - pos;
    size_t this_chunk = std::min(chunk, remaining);

    // Provide the next chunk of the SAME PoC bytes.
    if (JXL_DEC_SUCCESS !=
        JxlDecoderSetInput(dec.get(), data + pos, this_chunk)) {
      break;
    }

    DrainEvents(dec.get(), out_buf, flushed_once);

    // Attempt an early flush once we've delivered roughly half the data and
    // have an output buffer set.  This drives FrameDecoder::Flush()'s
    // force-draw of missing AC groups through FinalizeDecoding -> RenderRect
    // -> ProcessRow, the sibling route (H2) into the crash region.
    if (!did_mid_flush && !out_buf.empty() && pos + this_chunk >= size / 2) {
      JxlDecoderFlushImage(dec.get());  // may fail harmlessly if nothing ready
      did_mid_flush = true;
    }

    size_t consumed = this_chunk - JxlDecoderReleaseInput(dec.get());
    if (consumed == 0) {
      // Decoder wants more input but didn't consume this chunk: advance anyway
      // to avoid an infinite loop (we re-feed from the new position).
      pos += this_chunk;
    } else {
      pos += consumed;
    }
  }

  // Close input and drain to completion; a final flush exercises the fully
  // supplied partial path as well.
  JxlDecoderCloseInput(dec.get());
  DrainEvents(dec.get(), out_buf, flushed_once);
  if (!out_buf.empty()) {
    JxlDecoderFlushImage(dec.get());
  }

  return 0;
}