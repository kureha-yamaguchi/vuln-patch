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

// Obtain the declared argument type without depending on an enum name that
// differs between libjxl revisions.
template <typename Result, typename First, typename Second>
Second ProgressiveDetailArgument(Result (*)(First, Second));

struct Options {
  JxlPixelFormat format;
  bool keep_orientation;
  bool coalescing;
};

bool Configure(JxlDecoder* dec, const Options& options, void* runner) {
  return JxlDecoderSubscribeEvents(
             dec, JXL_DEC_BASIC_INFO | JXL_DEC_FRAME | JXL_DEC_FULL_IMAGE) ==
             JXL_DEC_SUCCESS &&
         JxlDecoderSetParallelRunner(dec, JxlThreadParallelRunner, runner) ==
             JXL_DEC_SUCCESS &&
         JxlDecoderSetKeepOrientation(dec, options.keep_orientation) ==
             JXL_DEC_SUCCESS &&
         JxlDecoderSetCoalescing(dec, options.coalescing) == JXL_DEC_SUCCESS;
}

bool ReasonableImage(const JxlBasicInfo& info) {
  const size_t max_pixels = 1u << 21;
  return info.xsize != 0 && info.ysize != 0 &&
         info.ysize <= max_pixels &&
         info.xsize <= max_pixels / info.ysize;
}

// This is deliberately a raw codestream: its fixed signature is followed by
// the seed's original frame headers and payload, without re-encoding them.
void DecodePartial(const uint8_t* data, size_t size, uint32_t flags,
                   const Options& options, void* runner) {
  if (size < 5) return;

  std::vector<uint8_t> codestream;
  codestream.reserve(size);
  codestream.push_back(0xff);
  codestream.push_back(0x0a);
  codestream.insert(codestream.end(), data + 2, data + size);

  auto dec = JxlDecoderMake(nullptr);
  if (!Configure(dec.get(), options, runner)) return;

  // Select a progressive rendering mode before decoding any frame data.
  typedef decltype(ProgressiveDetailArgument(
      &JxlDecoderSetProgressiveDetail)) Detail;
  JxlDecoderSetProgressiveDetail(dec.get(), static_cast<Detail>(1));

  size_t variable_cut = 2 + flags % (size - 2);
  size_t three_quarters = size * 3 / 4;
  size_t cuts[3] = {std::min(variable_cut, three_quarters),
                    std::max(variable_cut, three_quarters), size};

  std::vector<uint8_t> pixels;
  bool output_installed = false;
  bool have_input = false;
  size_t supplied_end = 0;

  for (size_t cut : cuts) {
    if (cut <= supplied_end) continue;

    size_t consumed = 0;
    if (have_input) {
      size_t unused = JxlDecoderReleaseInput(dec.get());
      if (unused > supplied_end) return;
      consumed = supplied_end - unused;
    }
    if (JxlDecoderSetInput(dec.get(), codestream.data() + consumed,
                           cut - consumed) != JXL_DEC_SUCCESS) {
      return;
    }
    have_input = true;
    supplied_end = cut;
    if (cut == size) JxlDecoderCloseInput(dec.get());

    bool need_more = false;
    for (int step = 0; step < 32; ++step) {
      JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
      if (status == JXL_DEC_BASIC_INFO) {
        JxlBasicInfo info;
        if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
            !ReasonableImage(info)) {
          return;
        }
      } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
        size_t bytes = 0;
        if (JxlDecoderImageOutBufferSize(dec.get(), &options.format, &bytes) !=
                JXL_DEC_SUCCESS ||
            bytes > (1u << 25)) {
          return;
        }
        pixels.resize(bytes);
        if (JxlDecoderSetImageOutBuffer(dec.get(), &options.format,
                                        pixels.data(), pixels.size()) !=
            JXL_DEC_SUCCESS) {
          return;
        }
        output_installed = true;
      } else if (status == JXL_DEC_NEED_MORE_INPUT) {
        need_more = true;
        break;
      } else if (status == JXL_DEC_FRAME ||
                 status == JXL_DEC_FULL_IMAGE) {
        continue;
      } else {
        return;
      }
    }

    if (!need_more) return;
    if (output_installed && cut < size) {
      // Exercise nonfinal FrameDecoder::Flush with only this prefix available.
      JxlDecoderFlushImage(dec.get());
    }
  }
}

// Preserve the reference target's direct (data, size - 4) input mapping.
void DecodeAnchor(const uint8_t* data, size_t size, const Options& options,
                  void* runner) {
  auto dec = JxlDecoderMake(nullptr);
  if (!Configure(dec.get(), options, runner)) return;
  if (JxlDecoderSetInput(dec.get(), data, size) != JXL_DEC_SUCCESS) return;
  JxlDecoderCloseInput(dec.get());

  std::vector<uint8_t> pixels;
  for (int step = 0; step < 32; ++step) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS ||
          !ReasonableImage(info)) {
        return;
      }
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      size_t bytes = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &options.format, &bytes) !=
              JXL_DEC_SUCCESS ||
          bytes > (1u << 25)) {
        return;
      }
      pixels.resize(bytes);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &options.format,
                                      pixels.data(), pixels.size()) !=
          JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FRAME ||
               status == JXL_DEC_FULL_IMAGE) {
      continue;
    } else {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 9 || size > (1u << 18)) return 0;

  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  const uint32_t chunk_flags = flags;
  size -= 4;

  // Match the reference harness's flag extraction and pixel-format mapping.
  const auto get_flag = [&flags](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) limit <<= 1;
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  bool get_alpha = !!get_flag(1);
  bool get_grayscale = !!get_flag(1);
  get_flag(1);  // Reference streaming selection; both routes run here.
  get_flag(1);  // JPEG-to-pixels selection.
  get_flag(1);  // Callback selection.
  Options options;
  options.keep_orientation = !!get_flag(1);
  options.coalescing = !!get_flag(1);
  JxlDataType type = static_cast<JxlDataType>(get_flag(JXL_TYPE_FLOAT16));
  JxlEndianness endianness =
      static_cast<JxlEndianness>(get_flag(JXL_BIG_ENDIAN));
  size_t alignment = get_flag(16);
  options.format = {
      static_cast<uint32_t>((get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0)),
      type, endianness, alignment};

  size_t workers =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, workers);

  // The new progressive, partial-flush route runs before the anchored replay.
  DecodePartial(data, size, chunk_flags, options, runner.get());
  DecodeAnchor(data, size, options, runner.get());
  return 0;
}