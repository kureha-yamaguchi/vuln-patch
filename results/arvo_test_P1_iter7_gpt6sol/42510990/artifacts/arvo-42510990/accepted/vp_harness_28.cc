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

#include "lib/jxl/base/data_parallel.h"

namespace {

void DecodePixels(const uint8_t* bytes, size_t length, JxlDataType type,
                  uint32_t channels) {
  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return;

  if (JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_FULL_IMAGE) !=
      JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetKeepOrientation(dec.get(), JXL_FALSE) != JXL_DEC_SUCCESS) {
    return;
  }
  if (JxlDecoderSetInput(dec.get(), bytes, length) != JXL_DEC_SUCCESS) return;
  JxlDecoderCloseInput(dec.get());

  const JxlPixelFormat format = {channels, type, JXL_NATIVE_ENDIAN, 0};
  std::vector<uint8_t> pixels;
  bool have_info = false;

  for (unsigned step = 0; step < 32; ++step) {
    const JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());
    if (status == JXL_DEC_BASIC_INFO) {
      JxlBasicInfo info;
      if (JxlDecoderGetBasicInfo(dec.get(), &info) != JXL_DEC_SUCCESS) return;
      if (info.xsize == 0 || info.ysize == 0 ||
          info.xsize > (1u << 20) / info.ysize) {
        return;
      }
      have_info = true;
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      if (!have_info) return;
      size_t needed = 0;
      if (JxlDecoderImageOutBufferSize(dec.get(), &format, &needed) !=
              JXL_DEC_SUCCESS ||
          needed > (1u << 24)) {
        return;
      }
      pixels.resize(needed);
      if (JxlDecoderSetImageOutBuffer(dec.get(), &format, pixels.data(),
                                      pixels.size()) != JXL_DEC_SUCCESS) {
        return;
      }
    } else if (status == JXL_DEC_FULL_IMAGE || status == JXL_DEC_SUCCESS ||
               status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      return;
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 16 || size > (1u << 20)) return 0;

  // The reference target reserves the final four bytes for options. Preserve
  // its codestream input verbatim for the anchored decode below.
  const size_t codestream_size = size - 4;

  // Construct a raw codestream variant. Bytes 2 onward retain fuzz-controlled
  // dimensions and frame data; the orientation bits in the image header are
  // varied independently using an option byte.
  std::vector<uint8_t> oriented;
  oriented.reserve(codestream_size);
  oriented.push_back(0xff);
  oriented.push_back(0x0a);
  oriented.insert(oriented.end(), data + 2, data + codestream_size);
  oriented[6] = static_cast<uint8_t>(
      (oriented[6] & ~uint8_t{0x0e}) |
      static_cast<uint8_t>((data[size - 4] & 7u) << 1));

  // This is a separate, working entry into pixel conversion: Run schedules
  // actual float-output decodes, which avoid the anchored U8 writer while
  // requesting that the decoder undo image orientation.
  jxl::ThreadPool pool(nullptr, nullptr);
  if (!pool.Run(
          0, 2, jxl::ThreadPool::NoInit,
          [&](uint32_t task, size_t) {
            if (task == 0) {
              DecodePixels(oriented.data(), oriented.size(), JXL_TYPE_FLOAT, 4);
            } else {
              DecodePixels(data, codestream_size, JXL_TYPE_FLOAT, 3);
            }
          },
          "FuzzUndoOrientation")) {
    return 0;
  }

  // Keep the original bytes-to-input mapping for the crash anchor.
  DecodePixels(data, codestream_size, JXL_TYPE_UINT8, 4);
  return 0;
}