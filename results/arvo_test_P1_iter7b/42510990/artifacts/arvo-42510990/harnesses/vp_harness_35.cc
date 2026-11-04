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

// Drive a full decode of the (jxl,size) codestream with an explicit option set.
// Keeps a WriteToU8 output buffer active so the WriteToU8Stage::ProcessRow /
// RenderRect path is exercised.  Returns after one full-image or error.
void RunDecode(const uint8_t* jxl, size_t size, bool get_alpha,
               bool get_grayscale, bool keep_orientation, bool coalescing,
               JxlDataType output_type, JxlEndianness endianness,
               size_t output_align) {
  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    return;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return;
  }
  // Option paths: keep_orientation / coalescing vary which render pipeline
  // configuration and which rect/upsampling geometry are produced.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  // Feed the whole codestream at once, exactly as the reference harness does.
  JxlDecoderSetInput(dec.get(), jxl, size);
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, output_type, endianness, output_align};

  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview_pixels;
  JxlBasicInfo info;
  bool have_info = false;

  // Guard against runaway loops / huge images.
  const size_t kMaxPixels = size_t(1) << 21;

  int iterations = 0;
  for (;;) {
    if (++iterations > 4096) break;
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR) break;
    if (status == JXL_DEC_NEED_MORE_INPUT) break;
    if (status == JXL_DEC_SUCCESS) break;

    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) break;
      have_info = true;
      if (info.xsize == 0 || info.ysize == 0) break;
      if (static_cast<uint64_t>(info.xsize) * info.ysize > kMaxPixels) break;
      continue;
    }

    if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      // Drives the preview-frame decode path (is_preview=true branch).
      preview_pixels.resize(buffer_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
      continue;
    }

    if (status == JXL_DEC_PREVIEW_IMAGE) {
      continue;
    }

    if (status == JXL_DEC_FRAME) {
      continue;
    }

    if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        break;
      }
      if (buffer_size > (size_t(1) << 28)) break;
      pixels.resize(buffer_size);
      // Setting an image-out buffer forces the WriteToU8 (uint8) render stage,
      // i.e. WriteToU8Stage::ProcessRow -> RenderRect -> ProcessBuffers.
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size())) {
        break;
      }
      continue;
    }

    if (status == JXL_DEC_FULL_IMAGE) {
      // Also exercise the Flush() force-draw path on the same frame state.
      JxlDecoderFlushImage(dec.get());
      continue;
    }

    // Unknown / unhandled status: stop.
    break;
  }
  (void)have_info;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Initialise highway target selection once.
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }

  if (size < 4) return 0;

  // ---- Byte-to-API mapping identical to the reference harness ----
  // The reference harness takes the LAST 4 bytes as a flags word and then
  // shortens the codestream by 4.  The recorded PoC was shaped for exactly
  // this split, so we must preserve it to keep the PoC a valid seed.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t codestream_size = size - 4;
  const uint8_t* jxl = data;

  size_t used_flag_bits = 0;
  auto getFlag = [&flags, &used_flag_bits](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) break;
    }
    if (limit == 0) limit = 1;
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  // Reproduce the reference harness's flag consumption ORDER so that the same
  // flag bytes decode to the same option values -> same code path for the PoC.
  bool get_alpha = !!getFlag(1);
  bool get_grayscale = !!getFlag(1);
  /* use_streaming  */ (void)getFlag(1);
  /* jpeg_to_pixels */ (void)getFlag(1);
  /* use_callback   */ (void)getFlag(1);
  bool keep_orientation = !!getFlag(1);
  bool coalescing = !!getFlag(1);
  JxlDataType output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  JxlEndianness output_endianness =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  size_t output_align = getFlag(16);
  /* decode_boxes */ (void)getFlag(1);

  uint32_t seed = flags ^ static_cast<uint32_t>(codestream_size);

  // Select a highway target, mirroring the reference harness's use of the flag
  // word to pick among supported targets (keeps the same dispatch variety).
  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[seed % targets.size()]);
  }

  // ---- Pass 1: faithful to the reference mapping (anchor) ----
  RunDecode(jxl, codestream_size, get_alpha, get_grayscale, keep_orientation,
            coalescing, output_type, output_endianness, output_align);

  // ---- Pass 2: NEW ROUTE -- same bytes, flipped option set ----
  // Drive the identical codestream through a second decoder with the opposite
  // coalescing and keep_orientation configuration and a forced RGB uint8
  // output.  This reaches RenderRect / ProcessBuffers with a different
  // render-pipeline configuration (different group/upsampling rect geometry
  // and virtual_ypadding) than the anchor pass -- the H5 variant route.
  RunDecode(jxl, codestream_size, /*get_alpha=*/true, /*get_grayscale=*/false,
            /*keep_orientation=*/!keep_orientation, /*coalescing=*/!coalescing,
            JXL_TYPE_UINT8, JXL_LITTLE_ENDIAN, /*output_align=*/0);

  // ---- Pass 3: grayscale variant, exercises channel-count-dependent
  // GetChannelMode / channel_shifts indexing in RenderRect ----
  RunDecode(jxl, codestream_size, /*get_alpha=*/false, /*get_grayscale=*/true,
            /*keep_orientation=*/false, /*coalescing=*/true, JXL_TYPE_UINT8,
            JXL_LITTLE_ENDIAN, /*output_align=*/0);

  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(0);
  }

  return 0;
}