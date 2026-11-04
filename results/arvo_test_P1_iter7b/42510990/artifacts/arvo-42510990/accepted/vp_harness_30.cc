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

int external_code = 0;

struct Spec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_callback;
  bool keep_orientation;
  bool coalescing;
  bool render_spot;
  uint32_t skip_sel;
};

struct CbData {
  size_t xsize = 0;
  size_t ysize = 0;
  uint32_t value = 0;
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CbData* d = static_cast<CbData*>(opaque);
  if (num_pixels && pixels) d->value += *static_cast<const uint8_t*>(pixels);
  d->value += static_cast<uint32_t>(x + y);
}

constexpr size_t kMaxPixels = 1 << 21;
constexpr size_t kMaxStored = 64u << 20;
constexpr size_t kMaxFrames = 64;

// Runs the decoder until success/error. Collects full-image buffers when
// store is true. Returns true iff JXL_DEC_SUCCESS was reached.
bool RunDecode(JxlDecoder* dec, const Spec& spec, bool store,
               std::vector<std::vector<uint8_t>>* frames, bool* stored_ok) {
  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};
  JxlBasicInfo info;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  CbData cb;
  size_t stored = 0;
  size_t num_full = 0;
  for (int iter = 0; iter < 100000; ++iter) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec);
    if (st == JXL_DEC_ERROR || st == JXL_DEC_NEED_MORE_INPUT) return false;
    if (st == JXL_DEC_SUCCESS) return true;
    if (st == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec, &info)) return false;
      if (info.xsize == 0 || info.ysize == 0) return false;
      if ((uint64_t)info.xsize * info.ysize > kMaxPixels) return false;
      if (info.have_preview &&
          (uint64_t)info.preview.xsize * info.preview.ysize > kMaxPixels)
        return false;
      cb.xsize = info.xsize;
      cb.ysize = info.ysize;
    } else if (st == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t sz = 0;
      if (JXL_DEC_SUCCESS != JxlDecoderPreviewOutBufferSize(dec, &format, &sz))
        return false;
      if (sz > (kMaxPixels * 16 + 4096)) return false;
      preview.assign(sz, 0);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec, &format, preview.data(), sz))
        return false;
    } else if (st == JXL_DEC_PREVIEW_IMAGE) {
      if (!preview.empty()) external_code ^= preview[0];
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec, &format, OutCallback, &cb))
          return false;
      } else {
        size_t sz = 0;
        if (JXL_DEC_SUCCESS != JxlDecoderImageOutBufferSize(dec, &format, &sz))
          return false;
        if (sz > (kMaxPixels * 16 + 4096)) return false;
        pixels.assign(sz, 0);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec, &format, pixels.data(), sz))
          return false;
      }
    } else if (st == JXL_DEC_FULL_IMAGE) {
      num_full++;
      if (num_full > kMaxFrames) return false;
      if (!spec.use_callback && !pixels.empty()) {
        external_code ^= pixels[pixels.size() / 2];
        if (store && *stored_ok) {
          if (stored + pixels.size() > kMaxStored) {
            *stored_ok = false;
          } else {
            stored += pixels.size();
            frames->push_back(pixels);
          }
        }
      } else {
        external_code ^= cb.value;
      }
    }
    // Other events (frame, color encoding, extensions) need no action.
  }
  return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  const auto getFlag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  // Same flag order as the project's djxl_fuzzer so the recorded PoC maps.
  Spec spec;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  (void)getFlag(1);  // use_streaming (not used: whole input set at once)
  (void)getFlag(1);  // jpeg_to_pixels
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.render_spot = !getFlag(1);  // decode_boxes bit reused: spot colors
  const auto targets = hwy::SupportedAndGeneratedTargets();
  uint32_t target_sel = getFlag(targets.size() - 1);
  spec.skip_sel = flags;

  hwy::SetSupportedTargetsForTest(targets[target_sel]);

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);
  auto dec = JxlDecoderMake(nullptr);

  bool setup_ok =
      JXL_DEC_SUCCESS ==
          JxlDecoderSubscribeEvents(
              dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                             JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                             JXL_DEC_FULL_IMAGE) &&
      JXL_DEC_SUCCESS == JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get()) &&
      JXL_DEC_SUCCESS ==
          JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation) &&
      JXL_DEC_SUCCESS ==
          JxlDecoderSetCoalescing(dec.get(), spec.coalescing) &&
      JXL_DEC_SUCCESS ==
          JxlDecoderSetRenderSpotcolors(dec.get(), spec.render_spot);

  if (setup_ok) {
    external_code ^= (int)JxlDecoderSizeHintBasicInfo(dec.get());

    // Pass 1: verbatim input, full decode (same bytes-to-API mapping).
    std::vector<std::vector<uint8_t>> frames1;
    bool stored_ok1 = true;
    JxlDecoderSetInput(dec.get(), data, size);
    JxlDecoderCloseInput(dec.get());
    bool ok1 = RunDecode(dec.get(), spec, true, &frames1, &stored_ok1);
    JxlDecoderReleaseInput(dec.get());

    // Pass 2: re-entrant use of the same decoder: rewind, skip frames, and
    // decode again. Render pipeline is rebuilt for the frames that remain
    // (including internally decoded reference frames).
    if (ok1 && !frames1.empty()) {
      JxlDecoderRewind(dec.get());
      size_t skip = spec.skip_sel % frames1.size();
      if (JXL_DEC_SUCCESS == JxlDecoderSetInput(dec.get(), data, size)) {
        JxlDecoderCloseInput(dec.get());
        JxlDecoderSkipFrames(dec.get(), skip);
        std::vector<std::vector<uint8_t>> frames2;
        bool stored_ok2 = true;
        bool ok2 = RunDecode(dec.get(), spec, true, &frames2, &stored_ok2);
        JxlDecoderReleaseInput(dec.get());
        // Oracle: decoding after skipping k frames must give the same pixels
        // as the corresponding frames of a full decode.
        if (ok2 && stored_ok1 && stored_ok2 && spec.coalescing &&
            !spec.use_callback && frames2.size() + skip == frames1.size()) {
          for (size_t i = 0; i < frames2.size(); ++i) {
            const auto& a = frames1[skip + i];
            const auto& b = frames2[i];
            if (a.size() != b.size() || memcmp(a.data(), b.data(), a.size())) {
              fprintf(stderr,
                      "[oracle:skipframes] frame %zu differs after skipping "
                      "%zu frames\n",
                      skip + i, skip);
              std::abort();
            }
          }
        }
      }
    }

    // Pass 3: reset the decoder and decode again with keep_orientation
    // flipped (different output-orientation path through the pipeline).
    JxlDecoderReset(dec.get());
    if (JXL_DEC_SUCCESS ==
            JxlDecoderSubscribeEvents(dec.get(),
                                      JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) &&
        JXL_DEC_SUCCESS == JxlDecoderSetParallelRunner(
                               dec.get(), JxlThreadParallelRunner,
                               runner.get()) &&
        JXL_DEC_SUCCESS == JxlDecoderSetKeepOrientation(
                               dec.get(), !spec.keep_orientation)) {
      JxlDecoderSetInput(dec.get(), data, size);
      JxlDecoderCloseInput(dec.get());
      bool dummy = false;
      RunDecode(dec.get(), spec, false, nullptr, &dummy);
      JxlDecoderReleaseInput(dec.get());
    }
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}