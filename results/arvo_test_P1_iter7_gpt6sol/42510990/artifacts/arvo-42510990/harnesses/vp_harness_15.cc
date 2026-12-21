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

// Obtain the declared argument type without depending on progressive-detail
// enumerator names, which vary between libjxl versions.
template <typename R, typename A, typename B>
B ProgressiveArgument(R (*)(A, B));

struct Options {
  bool alpha;
  bool grayscale;
  bool keep_orientation;
  bool coalescing;
  JxlDataType type;
  JxlEndianness endianness;
  size_t align;
};

bool Configure(JxlDecoder* dec, const Options& options, bool progressive,
               void* runner) {
  if (JxlDecoderSubscribeEvents(
          dec, JXL_DEC_BASIC_INFO | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return false;
  }
  if (JxlDecoderSetParallelRunner(dec, JxlThreadParallelRunner, runner) !=
      JXL_DEC_SUCCESS) {
    return false;
  }
  if (JxlDecoderSetKeepOrientation(dec, options.keep_orientation) !=
          JXL_DEC_SUCCESS ||
      JxlDecoderSetCoalescing(dec, options.coalescing) != JXL_DEC_SUCCESS) {
    return false;
  }

  if (progressive) {
    typedef decltype(ProgressiveArgument(
        &JxlDecoderSetProgressiveDetail)) ProgressiveDetail;
    if (JxlDecoderSetProgressiveDetail(
            dec, static_cast<ProgressiveDetail>(1)) != JXL_DEC_SUCCESS) {
      return false;
    }
  }
  return true;
}

bool HandleEvent(JxlDecoder* dec, JxlDecoderStatus status,
                 const JxlPixelFormat& format, std::vector<uint8_t>* pixels,
                 bool* output_installed) {
  if (status == JXL_DEC_BASIC_INFO) {
    JxlBasicInfo info;
    if (JxlDecoderGetBasicInfo(dec, &info) != JXL_DEC_SUCCESS ||
        info.xsize == 0 || info.ysize == 0 ||
        static_cast<uint64_t>(info.xsize) * info.ysize > (1u << 21)) {
      return false;
    }
  } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
    size_t bytes = 0;
    if (JxlDecoderImageOutBufferSize(dec, &format, &bytes) !=
            JXL_DEC_SUCCESS ||
        bytes > (1u << 25)) {
      return false;
    }
    pixels->resize(bytes);
    if (JxlDecoderSetImageOutBuffer(dec, &format, pixels->data(),
                                    pixels->size()) != JXL_DEC_SUCCESS) {
      return false;
    }
    *output_installed = true;
  }
  return true;
}

void DecodeIncrementally(const std::vector<uint8_t>& codestream,
                         const Options& options, uint32_t chunk_seed,
                         void* runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !Configure(dec.get(), options, true, runner)) return;

  const JxlPixelFormat format = {
      static_cast<uint32_t>((options.grayscale ? 1 : 3) +
                            (options.alpha ? 1 : 0)),
      JXL_TYPE_UINT8, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;
  bool output_installed = false;
  size_t exposed = 0;
  size_t consumed = 0;

  // Keep the original codestream storage alive throughout decoding. Each
  // NEED_MORE_INPUT leaves its unconsumed suffix in the next SetInput call.
  for (size_t step = 0; step < codestream.size() && step < 4096; ++step) {
    const size_t chunk = 1 + ((chunk_seed >> ((step & 3) * 8)) + step) % 19;
    exposed += std::min(chunk, codestream.size() - exposed);
    if (JxlDecoderSetInput(dec.get(), codestream.data() + consumed,
                           exposed - consumed) != JXL_DEC_SUCCESS) {
      return;
    }

    JxlDecoderStatus status = JXL_DEC_SUCCESS;
    for (size_t events = 0; events < 32; ++events) {
      status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_NEED_MORE_INPUT || status == JXL_DEC_SUCCESS ||
          status == JXL_DEC_ERROR) {
        break;
      }
      if (!HandleEvent(dec.get(), status, format, &pixels,
                       &output_installed)) {
        return;
      }
    }

    if (status != JXL_DEC_NEED_MORE_INPUT) return;
    const size_t unused = JxlDecoderReleaseInput(dec.get());
    if (unused > exposed - consumed) return;
    consumed = exposed - unused;

    // This is the distinct route: request a nonfinal render while some frame
    // payload is still withheld, after an actual U8 output buffer was set.
    if (output_installed && exposed < codestream.size()) {
      JxlDecoderFlushImage(dec.get());
    }
  }
}

void DecodeAnchor(const uint8_t* data, size_t size, const Options& options,
                  void* runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec || !Configure(dec.get(), options, false, runner)) return;

  const JxlPixelFormat format = {
      static_cast<uint32_t>((options.grayscale ? 1 : 3) +
                            (options.alpha ? 1 : 0)),
      options.type, options.endianness, options.align};
  std::vector<uint8_t> pixels;
  bool output_installed = false;

  if (JxlDecoderSetInput(dec.get(), data, size) != JXL_DEC_SUCCESS) return;
  JxlDecoderCloseInput(dec.get());

  for (size_t events = 0; events < 64; ++events) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR ||
        status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
    if (!HandleEvent(dec.get(), status, format, &pixels,
                     &output_installed)) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > (1u << 17)) return 0;

  uint32_t flags;
  memcpy(&flags, data + size - 4, sizeof(flags));
  const size_t codestream_size = size - 4;
  const uint32_t chunk_seed = flags;
  size_t used_flag_bits = 0;

  const auto get_flag = [&flags, &used_flag_bits](size_t max_value) {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      ++used_flag_bits;
    }
    if (used_flag_bits > 32) return size_t{0};
    const uint32_t result = flags % limit;
    flags /= limit;
    return static_cast<size_t>(result % (max_value + 1));
  };

  Options options;
  options.alpha = get_flag(1) != 0;
  options.grayscale = get_flag(1) != 0;
  get_flag(1);  // Original streaming flag.
  get_flag(1);  // Original JPEG-to-pixels flag.
  get_flag(1);  // Original callback flag.
  options.keep_orientation = get_flag(1) != 0;
  options.coalescing = get_flag(1) != 0;
  options.type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  options.endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  options.align = get_flag(16);
  get_flag(1);  // Original box-decoding flag.

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(
        targets[get_flag(targets.size() - 1)]);
  }

  const size_t workers = std::min<size_t>(
      2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, workers);
  if (runner) {
    // A raw-codestream variant has fixed signature bytes, while mutations
    // retain full control of the codestream headers, groups and frame payload.
    std::vector<uint8_t> variant;
    variant.reserve(codestream_size);
    variant.push_back(0xff);
    variant.push_back(0x0a);
    for (size_t i = 2; i < codestream_size; ++i) {
      variant.push_back(data[i]);
    }

    DecodeIncrementally(variant, options, chunk_seed, runner.get());

    // Preserve the reference harness's unmodified (data, size - 4) mapping
    // for the recorded seed after exercising the early-flush route.
    DecodeAnchor(data, codestream_size, options, runner.get());
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}