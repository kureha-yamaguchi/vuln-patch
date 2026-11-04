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
  bool render_spotcolors;
  bool want_extra_channels;
  bool do_rewind;
  bool use_runner;
};

struct CbData {
  size_t xsize = 0;
  size_t ysize = 0;
  uint32_t value = 0;
};

void ImageCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                   const void* pixels) {
  CbData* d = static_cast<CbData*>(opaque);
  if (!d || !pixels || num_pixels == 0) return;
  d->value += *static_cast<const uint8_t*>(pixels);
  (void)x;
  (void)y;
}

// One full decode pass. Exercises extra channel buffers and the spot-color
// render option, which change the render pipeline stage configuration
// (channel modes / trailing stages) feeding LowMemoryRenderPipeline::RenderRect.
void DecodePass(JxlDecoder* dec, const uint8_t* jxl, size_t size,
                const Spec& spec, size_t max_pixels) {
  JxlDecoderSetInput(dec, jxl, size);
  JxlDecoderCloseInput(dec);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};
  JxlPixelFormat ec_format = {1, spec.output_type, spec.output_endianness,
                              spec.output_align};

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool have_info = false;
  std::vector<uint8_t> pixels;
  std::vector<uint8_t> preview;
  std::vector<std::vector<uint8_t>> ec_bufs;
  CbData cb;

  for (int iter = 0; iter < 4096; iter++) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec);
    if (st == JXL_DEC_ERROR || st == JXL_DEC_NEED_MORE_INPUT ||
        st == JXL_DEC_SUCCESS) {
      break;
    } else if (st == JXL_DEC_BASIC_INFO) {
      if (JxlDecoderGetBasicInfo(dec, &info) != JXL_DEC_SUCCESS) break;
      have_info = true;
      uint64_t px = (uint64_t)info.xsize * (uint64_t)info.ysize;
      if (px > max_pixels) break;
      if (info.have_preview) {
        uint64_t pp =
            (uint64_t)info.preview.xsize * (uint64_t)info.preview.ysize;
        if (pp > max_pixels) break;
      }
      cb.xsize = info.xsize;
      cb.ysize = info.ysize;
    } else if (st == JXL_DEC_COLOR_ENCODING) {
      // nothing
    } else if (st == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t psz = 0;
      if (JxlDecoderPreviewOutBufferSize(dec, &format, &psz) !=
          JXL_DEC_SUCCESS)
        break;
      if (psz > ((size_t)1 << 26)) break;
      preview.resize(psz);
      if (JxlDecoderSetPreviewOutBuffer(dec, &format, preview.data(),
                                        preview.size()) != JXL_DEC_SUCCESS)
        break;
    } else if (st == JXL_DEC_PREVIEW_IMAGE) {
      if (!preview.empty()) external_code ^= preview[0];
    } else if (st == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      if (JxlDecoderGetFrameHeader(dec, &fh) == JXL_DEC_SUCCESS) {
        external_code ^= (int)fh.duration;
      }
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) break;
      if (spec.use_callback) {
        if (JxlDecoderSetImageOutCallback(dec, &format, ImageCallback, &cb) !=
            JXL_DEC_SUCCESS)
          break;
      } else {
        size_t isz = 0;
        if (JxlDecoderImageOutBufferSize(dec, &format, &isz) !=
            JXL_DEC_SUCCESS)
          break;
        if (isz > ((size_t)1 << 27)) break;
        pixels.resize(isz);
        if (JxlDecoderSetImageOutBuffer(dec, &format, pixels.data(),
                                        pixels.size()) != JXL_DEC_SUCCESS)
          break;
      }
      if (spec.want_extra_channels) {
        uint32_t nec = std::min<uint32_t>(info.num_extra_channels, 8);
        ec_bufs.resize(nec);
        for (uint32_t i = 0; i < nec; i++) {
          size_t esz = 0;
          if (JxlDecoderExtraChannelBufferSize(dec, &ec_format, &esz, i) !=
              JXL_DEC_SUCCESS)
            continue;
          if (esz > ((size_t)1 << 26)) continue;
          ec_bufs[i].resize(esz);
          JxlDecoderSetExtraChannelBuffer(dec, &ec_format, ec_bufs[i].data(),
                                          ec_bufs[i].size(), i);
        }
      }
    } else if (st == JXL_DEC_FULL_IMAGE) {
      if (!pixels.empty()) external_code ^= pixels[pixels.size() / 2];
      for (auto& b : ec_bufs)
        if (!b.empty()) external_code ^= b[0];
    } else {
      // Unexpected / unsubscribed event; stop.
      break;
    }
  }
  external_code ^= (int)cb.value;
  JxlDecoderReleaseInput(dec);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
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

  // Same flag layout as the reference harness so the recorded PoC maps to the
  // same output format / options.
  Spec spec;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  bool use_streaming = !!getFlag(1);
  (void)use_streaming;
  bool jpeg_to_pixels = !!getFlag(1);
  (void)jpeg_to_pixels;
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  bool decode_boxes = !!getFlag(1);
  (void)decode_boxes;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  uint32_t target_idx = getFlag(targets.size() - 1);

  // Extra knobs for this harness (leftover flag bits).
  spec.render_spotcolors = !getFlag(1);
  spec.want_extra_channels = !getFlag(1);
  spec.do_rewind = !getFlag(1);
  spec.use_runner = !!getFlag(1);

  size_t max_pixels = (size_t)1 << 21;

  hwy::SetSupportedTargetsForTest(targets[target_idx]);

  {
    size_t num_threads =
        std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
    auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);
    auto dec = JxlDecoderMake(nullptr);
    JxlDecoder* d = dec.get();
    bool ok = true;
    if (JxlDecoderSubscribeEvents(
            d, JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                   JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                   JXL_DEC_FULL_IMAGE) != JXL_DEC_SUCCESS) {
      ok = false;
    }
    if (ok && spec.use_runner) {
      if (JxlDecoderSetParallelRunner(d, JxlThreadParallelRunner,
                                      runner.get()) != JXL_DEC_SUCCESS) {
        ok = false;
      }
    }
    if (ok) {
      JxlDecoderSetKeepOrientation(d, spec.keep_orientation);
      JxlDecoderSetCoalescing(d, spec.coalescing);
      // New route: spot-color rendering changes which extra channels are
      // composited by the render pipeline (different stage/channel modes).
      JxlDecoderSetRenderSpotcolors(d, spec.render_spotcolors);

      DecodePass(d, data, size, spec, max_pixels);

      if (spec.do_rewind) {
        // Re-entrant use: rewind and decode the same bytes again with a
        // different output configuration and stage setup.
        JxlDecoderRewind(d);
        Spec spec2 = spec;
        spec2.get_alpha = !spec.get_alpha;
        spec2.output_type = JXL_TYPE_UINT8;
        spec2.use_callback = false;
        spec2.want_extra_channels = !spec.want_extra_channels;
        JxlDecoderSetRenderSpotcolors(d, !spec.render_spotcolors);
        DecodePass(d, data, size, spec2, max_pixels);
      }
    }
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}