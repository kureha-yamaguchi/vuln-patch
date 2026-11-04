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

#include <atomic>

namespace {

int external_code = 0;

struct FuzzSpec {
  JxlDataType output_type;
  JxlEndianness output_endianness;
  size_t output_align;
  bool get_alpha;
  bool get_grayscale;
  bool use_streaming;
  bool jpeg_to_pixels;
  bool use_callback;
  bool keep_orientation;
  bool decode_boxes;
  bool coalescing;
  uint32_t random_seed;
};

constexpr size_t kMaxPixels = 1 << 21;

void* GetRunner() {
  static JxlThreadParallelRunnerPtr runner = JxlThreadParallelRunnerMake(
      nullptr,
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads()));
  return runner.get();
}

// Callback bookkeeping + oracle: every row segment handed to the output
// callback must lie inside the image the decoder announced.
struct CbData {
  std::atomic<size_t> xsize{0};
  std::atomic<size_t> ysize{0};
  std::atomic<bool> check{false};
  std::atomic<uint32_t> value{0};
};

void OutCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                 const void* pixels) {
  CbData* d = static_cast<CbData*>(opaque);
  if (d->check.load()) {
    size_t xs = d->xsize.load(), ys = d->ysize.load();
    if (num_pixels > xs || x + num_pixels > xs || y >= ys) {
      fprintf(stderr,
              "[oracle:cb-bounds] callback row x=%zu y=%zu n=%zu outside "
              "image %zux%zu\n",
              x, y, num_pixels, xs, ys);
      std::abort();
    }
  }
  if (num_pixels && pixels) {
    d->value.fetch_add(*static_cast<const uint8_t*>(pixels));
  }
}

bool TooBig(const JxlBasicInfo& info) {
  if (info.xsize == 0 || info.ysize == 0) return true;
  if (static_cast<uint64_t>(info.xsize) * info.ysize > kMaxPixels) return true;
  if (info.have_preview &&
      static_cast<uint64_t>(info.preview.xsize) * info.preview.ysize >
          kMaxPixels)
    return true;
  return false;
}

// Route 1: frame-header inspection + pixel-callback output (low-memory
// pipeline with a callback write stage instead of the RGB8 buffer stage).
void ProbeCallbackRoute(const uint8_t* in, size_t n) {
  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO | JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE))
    return;
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, GetRunner()))
    return;
  if (JXL_DEC_SUCCESS != JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE))
    return;
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), JXL_TRUE)) return;
  JxlDecoderSetInput(dec.get(), in, n);
  JxlDecoderCloseInput(dec.get());

  CbData cb;
  JxlPixelFormat fmt = {4, JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  for (int iter = 0; iter < 4096; ++iter) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec.get());
    if (st == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) return;
      if (TooBig(info)) return;
      cb.xsize = info.xsize;
      cb.ysize = info.ysize;
      cb.check = true;
    } else if (st == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      memset(&fh, 0, sizeof(fh));
      if (JXL_DEC_SUCCESS != JxlDecoderGetFrameHeader(dec.get(), &fh)) return;
      external_code ^= static_cast<int>(fh.duration);
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetImageOutCallback(dec.get(), &fmt, OutCallback, &cb))
        return;
    } else if (st == JXL_DEC_FULL_IMAGE) {
      continue;
    } else {
      // SUCCESS, ERROR, NEED_MORE_INPUT (input closed), anything else.
      break;
    }
  }
  external_code ^= static_cast<int>(cb.value.load());
}

// Route 2 (anchor): same bytes, the reference harness's decode-to-buffer mode
// selected by the trailing flag word, with optional streaming + early flush.
void AnchorDecode(const uint8_t* in, size_t n, const FuzzSpec& spec) {
  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_PREVIEW_IMAGE |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE))
    return;
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, GetRunner()))
    return;
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSetKeepOrientation(dec.get(), spec.keep_orientation))
    return;
  if (JXL_DEC_SUCCESS != JxlDecoderSetCoalescing(dec.get(), spec.coalescing))
    return;

  uint32_t channels = (spec.get_grayscale ? 1 : 3) + (spec.get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, spec.output_type, spec.output_endianness,
                           spec.output_align};

  std::mt19937 mt(spec.random_seed);
  size_t chunk_max = std::max<size_t>(1, n / 16);
  size_t fed_end = 0;
  if (!spec.use_streaming) {
    fed_end = n;
    JxlDecoderSetInput(dec.get(), in, n);
    JxlDecoderCloseInput(dec.get());
  } else {
    fed_end = std::min(n, 1 + static_cast<size_t>(mt() % chunk_max));
    JxlDecoderSetInput(dec.get(), in, fed_end);
    if (fed_end == n) JxlDecoderCloseInput(dec.get());
  }

  CbData cb;
  std::vector<uint8_t> pixels, preview;
  bool buffer_set = false;
  bool tested_flush = false;

  for (int iter = 0; iter < 100000; ++iter) {
    JxlDecoderStatus st = JxlDecoderProcessInput(dec.get());
    if (st == JXL_DEC_NEED_MORE_INPUT) {
      if (!spec.use_streaming || fed_end >= n) return;
      size_t rem = JxlDecoderReleaseInput(dec.get());
      size_t consumed = fed_end - rem;
      fed_end = std::min(n, fed_end + 1 + static_cast<size_t>(mt() % chunk_max));
      JxlDecoderSetInput(dec.get(), in + consumed, fed_end - consumed);
      if (fed_end == n) JxlDecoderCloseInput(dec.get());
      if (buffer_set && !tested_flush && fed_end > n / 2) {
        tested_flush = true;
        JxlDecoderFlushImage(dec.get());
      }
      continue;
    }
    if (st == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JXL_DEC_SUCCESS != JxlDecoderGetBasicInfo(dec.get(), &info)) return;
      if (TooBig(info)) return;
      cb.xsize = info.xsize;
      cb.ysize = info.ysize;
      cb.check = spec.coalescing;
    } else if (st == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t sz = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &sz))
        return;
      preview.resize(sz);
      if (JXL_DEC_SUCCESS != JxlDecoderSetPreviewOutBuffer(
                                 dec.get(), &format, preview.data(), sz))
        return;
    } else if (st == JXL_DEC_PREVIEW_IMAGE) {
      if (!preview.empty()) external_code ^= preview[0];
    } else if (st == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      memset(&fh, 0, sizeof(fh));
      if (JXL_DEC_SUCCESS != JxlDecoderGetFrameHeader(dec.get(), &fh)) return;
      external_code ^= static_cast<int>(fh.timecode);
    } else if (st == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (spec.use_callback) {
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutCallback(
                                   dec.get(), &format, OutCallback, &cb))
          return;
      } else {
        size_t sz = 0;
        if (JXL_DEC_SUCCESS !=
            JxlDecoderImageOutBufferSize(dec.get(), &format, &sz))
          return;
        pixels.resize(sz);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                   dec.get(), &format, pixels.data(), sz))
          return;
      }
      buffer_set = true;
    } else if (st == JXL_DEC_FULL_IMAGE) {
      if (!pixels.empty()) external_code ^= pixels[pixels.size() / 2];
      buffer_set = false;
    } else {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;
  uint32_t flags = 0;
  size_t used_flag_bits = 0;
  memcpy(&flags, data + size - 4, 4);
  size -= 4;

  bool bits_ok = true;
  const auto getFlag = [&](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used_flag_bits++;
      if (used_flag_bits > 32) bits_ok = false;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  FuzzSpec spec;
  spec.random_seed = flags ^ static_cast<uint32_t>(size);
  spec.get_alpha = !!getFlag(1);
  spec.get_grayscale = !!getFlag(1);
  spec.use_streaming = !!getFlag(1);
  spec.jpeg_to_pixels = !!getFlag(1);
  spec.use_callback = !!getFlag(1);
  spec.keep_orientation = !!getFlag(1);
  spec.coalescing = !!getFlag(1);
  spec.output_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  spec.output_endianness = static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  spec.output_align = getFlag(16);
  spec.decode_boxes = !!getFlag(1);

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (targets.empty()) return 0;
  uint32_t target_idx = getFlag(targets.size() - 1);
  if (!bits_ok || target_idx >= targets.size()) return 0;

  // Container dialect: inputs that already carry a JXL signature (the PoC
  // does: ff 0a) are passed verbatim; anything else is spliced behind a bare
  // codestream signature so mutations stay inside the codestream dialect.
  const uint8_t* in = data;
  size_t n = size;
  std::vector<uint8_t> framed;
  JxlSignature sig = JxlSignatureCheck(data, size);
  if (sig != JXL_SIG_CODESTREAM && sig != JXL_SIG_CONTAINER) {
    framed.reserve(size + 2);
    framed.push_back(0xff);
    framed.push_back(0x0a);
    framed.insert(framed.end(), data, data + size);
    in = framed.data();
    n = framed.size();
  }

  hwy::SetSupportedTargetsForTest(targets[target_idx]);
  // New route first: frame header + callback write stage.
  ProbeCallbackRoute(in, n);
  // Anchored route: flag-selected output mode (RGB8 buffer -> WriteToU8Stage).
  AnchorDecode(in, n, spec);
  hwy::SetSupportedTargetsForTest(0);

  return 0;
}