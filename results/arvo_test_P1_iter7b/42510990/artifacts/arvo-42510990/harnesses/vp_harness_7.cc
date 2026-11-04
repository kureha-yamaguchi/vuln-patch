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
#include "jxl/resizable_parallel_runner.h"
#include "jxl/resizable_parallel_runner_cxx.h"

// H5 route: drive a full (non-early-flush) modular decode of a frame whose
// geometry (upsampling / extra channels / channel shifts) is fuzzer-controlled,
// into LowMemoryRenderPipeline::RenderRect, via a RESIZABLE parallel runner
// (a public entry point/thread-pool path no accepted harness exercises). This
// changes use_group_ids / thread indexing inside RenderRect vs the single-
// threaded PoC path, so the frame-geometry consistency assumption is tested
// along a different buffer-indexing branch.

namespace {

// Fixed JXL codestream signature so the fuzzer starts inside the right dialect
// (bare codestream, not container): 0xFF 0x0A.
constexpr uint8_t kSig[2] = {0xff, 0x0a};

void RunDecode(const uint8_t* jxl, size_t size, bool keep_orientation,
               bool grayscale, bool alpha, JxlDataType type,
               uint32_t hint_threads) {
  auto runner = JxlResizableParallelRunnerMake(nullptr);
  if (!runner) return;
  // Pick a worker count based on the fuzzed hint; keep small for speed.
  uint32_t threads =
      JxlResizableParallelRunnerSuggestThreads(64, 64);
  if (threads == 0) threads = 1;
  threads = 1 + (hint_threads % std::min<uint32_t>(threads, 4u));
  JxlResizableParallelRunnerSetThreads(runner.get(), threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlResizableParallelRunner,
                             runner.get())) {
    return;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation ? JXL_TRUE
                                                           : JXL_FALSE);

  // Full input at once; NO early flush: let FinalizeFrame -> Flush ->
  // FinalizeDecoding -> ProcessBuffers -> RenderRect run on the complete frame.
  if (JXL_DEC_SUCCESS != JxlDecoderSetInput(dec.get(), jxl, size)) return;
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (grayscale ? 1 : 3) + (alpha ? 1 : 0);
  JxlPixelFormat format = {channels, type, JXL_NATIVE_ENDIAN, 0};

  JxlBasicInfo info;
  bool have_info = false;
  std::vector<uint8_t> pixels;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR || status == JXL_DEC_SUCCESS) break;
    if (status == JXL_DEC_NEED_MORE_INPUT) break;

    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      have_info = true;
      // Gate on a pixel budget to avoid gigantic allocations / timeouts, but
      // do NOT clamp the geometry fields that drive the bug.
      uint64_t px = (uint64_t)info.xsize * (uint64_t)info.ysize;
      if (px == 0 || px > (1u << 22)) break;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buf_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buf_size)) {
        break;
      }
      if (buf_size == 0 || buf_size > (64u << 20)) break;
      pixels.resize(buf_size);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, pixels.data(),
                                 pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_FRAME) {
      // Metamorphic/consistency oracle: frame header dimensions must be
      // consistent with the basic-info image dimensions when coalescing the
      // default (coalesced) output. A frame claiming to be larger than the
      // declared image but still routed through the same output buffer is the
      // exact geometry-inconsistency the root cause is about. We only flag it
      // when the library itself accepted both headers (no false positive on
      // rejected input).
      JxlFrameHeader fh;
      if (have_info &&
          JXL_DEC_SUCCESS == JxlDecoderGetFrameHeader(dec.get(), &fh)) {
        // For a coalesced (default) decode the per-frame layer dimensions
        // should fit within the declared image canvas. A gross mismatch here
        // means the geometry fed to the render pipeline is inconsistent with
        // the allocated output storage.
        if (fh.layer_info.xsize != 0 && fh.layer_info.ysize != 0) {
          if (fh.layer_info.xsize > info.xsize &&
              fh.layer_info.crop_x0 == 0 &&
              fh.layer_info.have_crop == JXL_FALSE) {
            fprintf(stderr,
                    "[oracle:frame-geom] coalesced frame layer xsize %u "
                    "exceeds canvas xsize %u without crop\n",
                    fh.layer_info.xsize, info.xsize);
            std::abort();
          }
          if (fh.layer_info.ysize > info.ysize &&
              fh.layer_info.crop_y0 == 0 &&
              fh.layer_info.have_crop == JXL_FALSE) {
            fprintf(stderr,
                    "[oracle:frame-geom] coalesced frame layer ysize %u "
                    "exceeds canvas ysize %u without crop\n",
                    fh.layer_info.ysize, info.ysize);
            std::abort();
          }
        }
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Got a full image for this frame; keep looping for more frames.
      continue;
    } else {
      // Unknown / unrequested event: stop.
      break;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    // Keep the generated highway target deterministic/fast.
    initialized = true;
  }

  if (size < 8) return 0;

  // Carve option bytes from the front; these pick decode modes (output type,
  // channel layout, orientation handling, thread count) without touching the
  // codestream geometry, which the fuzzer owns in the payload.
  uint8_t opt0 = data[0];
  uint8_t opt1 = data[1];
  const uint8_t* payload = data + 2;
  size_t payload_size = size - 2;

  bool grayscale = opt0 & 1;
  bool alpha = (opt0 >> 1) & 1;
  bool keep_orientation = (opt0 >> 2) & 1;
  JxlDataType type;
  switch ((opt0 >> 3) & 3) {
    case 0: type = JXL_TYPE_UINT8; break;
    case 1: type = JXL_TYPE_UINT16; break;
    case 2: type = JXL_TYPE_FLOAT16; break;
    default: type = JXL_TYPE_FLOAT; break;
  }
  uint32_t hint_threads = opt1;

  // Build the codestream buffer: if the payload does not already start with the
  // JXL signature, splice it in so the fuzzer starts inside the modular/VarDCT
  // JXL dialect instead of having to rediscover the magic. The recorded PoC
  // starts with ff 0a, so when it (or a close mutation) arrives we keep its
  // bytes verbatim after the signature.
  std::vector<uint8_t> buf;
  if (payload_size >= 2 && payload[0] == kSig[0] && payload[1] == kSig[1]) {
    buf.assign(payload, payload + payload_size);
  } else {
    buf.reserve(payload_size + 2);
    buf.push_back(kSig[0]);
    buf.push_back(kSig[1]);
    buf.insert(buf.end(), payload, payload + payload_size);
  }

  RunDecode(buf.data(), buf.size(), keep_orientation, grayscale, alpha, type,
            hint_threads);

  return 0;
}