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

// Mirror the reference harness's option carving exactly, so the recorded PoC
// (which places its flags in the trailing 4 bytes) hits the same API path.
struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool keep_orientation;
  bool coalescing;
  uint32_t random_seed;
};

// Run a full decode exactly like the reference harness: all input at once,
// image out buffer set, flush at the end. This is the anchored route that
// reproduces the PoC's drive into FinalizeDecoding -> RenderRect -> ProcessRow.
bool DecodeFull(const uint8_t* jxl, size_t size, size_t max_pixels,
                const FuzzSpec& spec, bool use_callback) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(
          dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_EXTENSIONS |
                         JXL_DEC_COLOR_ENCODING | JXL_DEC_PREVIEW_IMAGE |
                         JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE |
                         JXL_DEC_JPEG_RECONSTRUCTION | JXL_DEC_BOX)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;

  struct CallbackData {
    size_t xsize = 0;
    size_t ysize = 0;
    uint32_t value = 0;
  } cb_data;
  auto decode_callback = +[](void* opaque, size_t x, size_t y,
                             size_t num_pixels, const void* p) {
    CallbackData* d = static_cast<CallbackData*>(opaque);
    if (num_pixels && p) {
      d->value += *static_cast<const uint8_t*>(p);
    }
    (void)x;
    (void)y;
  };

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      return false;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
        return false;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        return false;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      if (use_callback) {
        cb_data.xsize = info.xsize;
        cb_data.ysize = info.ysize;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec.get(), &format, decode_callback,
                                          &cb_data)) {
          return false;
        }
      } else {
        pixels.resize(buffer_size);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                        pixels.size())) {
          return false;
        }
      }
    } else if (status == JXL_DEC_FRAME) {
      // keep going
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // keep going; there may be more frames
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else if (status == JXL_DEC_BOX) {
      // ignore boxes
    } else {
      // unknown, stop
      return false;
    }
  }
}

// NEW ROUTE: streaming decode with an early Flush. This drives the same
// malformed geometry into FrameDecoder::Flush -> FinalizeDecoding ->
// LowMemoryRenderPipeline::ProcessBuffers -> RenderRect on the progressive /
// force-draw path, which is a different entry into the region than the
// full-decode anchor. We set the image-out buffer early and call
// JxlDecoderFlushImage before all input is consumed so RenderRect runs on
// incomplete AC groups (H5: upsampling / extra-channel geometry mismatch).
bool DecodeStreamingFlush(const uint8_t* jxl, size_t size, size_t max_pixels,
                          const FuzzSpec& spec) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return false;
  }
  JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), spec.coalescing);

  JxlBasicInfo info;
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  std::vector<uint8_t> pixels;

  // Feed the input incrementally, chunk by chunk.
  size_t fed = 0;
  // Start with a modest initial chunk so basic info / headers can be read.
  size_t chunk = size / 8 + 1;
  bool have_info = false;
  bool flushed = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) {
      return false;
    } else if (status == JXL_DEC_NEED_MORE_INPUT) {
      // Release any consumed input, then provide more.
      size_t remaining = JxlDecoderReleaseInput(dec.get());
      (void)remaining;
      if (fed >= size) {
        // No more input to give; try a final flush on partial data, then stop.
        if (have_info && !pixels.empty()) {
          JxlDecoderFlushImage(dec.get());
        }
        JxlDecoderCloseInput(dec.get());
        // One more process attempt; if still needs input, we are done.
        JxlDecoderStatus s2 = JxlDecoderProcessInput(dec.get());
        if (s2 == JXL_DEC_NEED_MORE_INPUT || s2 == JXL_DEC_ERROR) return false;
        if (s2 == JXL_DEC_SUCCESS) return true;
        // fall through loop once more
        continue;
      }
      size_t give = std::min(chunk, size - fed);
      // Hand the slice [0, fed+give) so already-consumed bytes stay valid.
      JxlDecoderSetInput(dec.get(), jxl, fed + give);
      fed += give;
      if (fed >= size) {
        JxlDecoderCloseInput(dec.get());
      }
      // Grow chunk to make progress.
      chunk = chunk + chunk / 2 + 1;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) {
        return false;
      }
      if (static_cast<uint64_t>(info.xsize) * info.ysize > max_pixels) {
        return false;
      }
      have_info = true;
    } else if (status == JXL_DEC_FRAME) {
      // continue
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        return false;
      }
      pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        return false;
      }
      // Force an early flush: this drives RenderRect on incomplete AC groups,
      // the progressive force-draw path through FrameDecoder::Flush.
      if (!flushed) {
        JxlDecoderFlushImage(dec.get());
        flushed = true;
      }
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Flush again after each frame for good measure (streaming re-render).
      JxlDecoderFlushImage(dec.get());
    } else if (status == JXL_DEC_SUCCESS) {
      return true;
    } else {
      return false;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Exactly mirror the reference harness's prefix handling: the last 4 bytes
  // are option flags, and the preceding bytes are the codestream fed to the
  // decoder. This keeps the recorded PoC byte-for-byte on the crashing path.
  if (size < 4) return 0;

  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) return 0;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = static_cast<uint32_t>(flags ^ size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  bool use_streaming = !!getFlag(1);
  (void)use_streaming;  // we drive streaming ourselves as a second route
  bool jpeg_to_pixels = !!getFlag(1);
  (void)jpeg_to_pixels;
  bool use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);

  size_t max_pixels = 1 << 21;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[getFlag(targets.size() - 1)]);
  }

  // ANCHOR: full decode, exactly as the reference harness drives the PoC.
  // This reproduces the known crash on the vulnerable build via
  // FinalizeDecoding -> RenderRect -> WriteToU8Stage::ProcessRow.
  DecodeFull(data, size, max_pixels, spec, use_callback);

  // NEW ROUTE (H5): on the fixed build, where the anchor no longer crashes,
  // drive the same bytes through the streaming + early-Flush path, exercising
  // FrameDecoder::Flush -> ProcessBuffers -> RenderRect on incomplete/partial
  // AC groups with potentially inconsistent upsampled geometry. This is an
  // entry into the region (JxlDecoderFlushImage / streaming / ReleaseInput)
  // that the accepted full-decode harness does not take.
  DecodeStreamingFlush(data, size, max_pixels, spec);

  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(0);
  }

  return 0;
}