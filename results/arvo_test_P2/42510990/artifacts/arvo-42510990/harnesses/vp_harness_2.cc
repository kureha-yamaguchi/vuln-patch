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
};

struct CallbackData {
  std::vector<uint8_t>* buf = nullptr;
  size_t xsize = 0;
  size_t ysize = 0;
  size_t bpp = 0;
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CallbackData* d = static_cast<CallbackData*>(opaque);
  if (!d || !d->buf || !pixels) return;
  if (y >= d->ysize || x > d->xsize || num_pixels > d->xsize - x) return;
  size_t off = (y * d->xsize + x) * d->bpp;
  size_t len = num_pixels * d->bpp;
  if (off + len > d->buf->size()) return;
  memcpy(d->buf->data() + off, pixels, len);
}

size_t SampleSize(JxlDataType t) {
  switch (t) {
    case JXL_TYPE_FLOAT: return 4;
    case JXL_TYPE_UINT8: return 1;
    case JXL_TYPE_UINT16: return 2;
    case JXL_TYPE_FLOAT16: return 2;
    default: return 1;
  }
}

// Decode once with the given decoder and runner. Returns true if a full image
// was produced; fills *out with the first full-image pixels if non-null.
bool DecodeOnce(JxlDecoder* dec, const Spec& spec, const uint8_t* jxl,
                size_t size, std::vector<uint8_t>* out) {
  if (JXL_DEC_SUCCESS != JxlDecoderSubscribeEvents(
          dec, JXL_DEC_BASIC_INFO | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE)) {
    return false;
  }
  // Exercise a route not taken by the reference harness.
  JxlDecoderSetRenderSpotcolors(dec, spec.render_spot ? JXL_TRUE : JXL_FALSE);
  JxlDecoderSetKeepOrientation(dec, spec.keep_orientation ? JXL_TRUE
                                                          : JXL_FALSE);
  JxlDecoderSetCoalescing(dec, spec.coalescing ? JXL_TRUE : JXL_FALSE);

  JxlDecoderSetInput(dec, jxl, size);
  JxlDecoderCloseInput(dec);

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  JxlBasicInfo info;
  memset(&info, 0, sizeof(info));
  bool got_full = false;
  std::vector<uint8_t> pixels;
  CallbackData cb;

  for (;;) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec);
    if (st == JXL_DEC_ERROR || st == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (st == JXL_DEC_SUCCESS) {
      break;
    } else if (st == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec, &info)) break;
      // Guard against absurd allocations.
      if ((uint64_t)info.xsize * info.ysize > (1u << 22)) break;
    } else if (st == JXL_DEC_FRAME) {
      // nothing
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t need = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderImageOutBufferSize(dec, &format, &need)) {
        break;
      }
      if (need == 0 || need > (1u << 27)) break;
      if (spec.use_callback) {
        cb.buf = &pixels;
        cb.xsize = info.xsize;
        cb.ysize = info.ysize;
        cb.bpp = channels * SampleSize(spec.output_type);
        pixels.assign(cb.xsize * cb.ysize * cb.bpp, 0);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutCallback(dec, &format, OutCallback, &cb)) {
          break;
        }
      } else {
        pixels.resize(need);
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetImageOutBuffer(dec, &format, pixels.data(),
                                        pixels.size())) {
          break;
        }
      }
    } else if (st == JXL_DEC_FULL_IMAGE) {
      got_full = true;
      if (out && out->empty()) {
        *out = pixels;
      }
    } else {
      // Unknown / unsubscribed event; stop.
      break;
    }
  }
  return got_full;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;
  const uint8_t* payload = data;

  size_t used_bits = 0;
  auto getFlag = [&](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_bits++;
      if (used_bits > 32) return 0;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  Spec spec;
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.render_spot = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);

  // Keep signature-check reachable as an extra public entry point.
  JxlSignatureCheck(payload, payload_size);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    uint32_t ti = getFlag(targets.size() - 1);
    hwy::SetSupportedTargetsForTest(targets[ti % targets.size()]);
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  // --- Pass 1: threaded decode, capture pixels. ---
  std::vector<uint8_t> pixels_a;
  bool ok_a = false;
  {
    auto dec = JxlDecoderMake(nullptr);
    if (dec) {
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get());
      ok_a = DecodeOnce(dec.get(), spec, payload, payload_size, &pixels_a);

      // --- Pass 2 via Rewind: same decoder, same settings. ---
      JxlDecoderRewind(dec.get());
      JxlDecoderSetParallelRunner(dec.get(), JxlThreadParallelRunner,
                                  runner.get());
      std::vector<uint8_t> pixels_b;
      bool ok_b = DecodeOnce(dec.get(), spec, payload, payload_size, &pixels_b);

      // Oracle: a deterministic decoder must produce identical output from
      // identical input and settings. A mismatch means the render pipeline
      // consumed stale / uninitialised group data.
      if (ok_a && ok_b && !pixels_a.empty() && !pixels_b.empty()) {
        if (pixels_a.size() == pixels_b.size() &&
            memcmp(pixels_a.data(), pixels_b.data(), pixels_a.size()) != 0) {
          fprintf(stderr,
                  "[oracle:rewind-determinism] identical input decoded to "
                  "differing pixels\n");
          std::abort();
        }
      }
    }
  }

  // --- Pass 3 via Reset: fresh single-threaded decode, flipped options. ---
  {
    auto dec = JxlDecoderMake(nullptr);
    if (dec) {
      JxlDecoderReset(dec.get());
      Spec spec2 = spec;
      spec2.render_spot = !spec.render_spot;
      spec2.keep_orientation = !spec.keep_orientation;
      spec2.coalescing = !spec.coalescing;
      std::vector<uint8_t> pixels_c;
      DecodeOnce(dec.get(), spec2, payload, payload_size, &pixels_c);
    }
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}