#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <atomic>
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

// Oracle state shared with the image-out callback. The callback is invoked by
// the render pipeline write stage (the very region under analysis). We verify a
// relation that must hold for ANY correct implementation: every pixel segment
// handed to the callback must lie fully inside the image dimensions that the
// decoder itself reported through JxlDecoderGetBasicInfo, and the total number
// of bytes implied by those segments must not exceed the buffer size the
// decoder asked us to allocate via JxlDecoderImageOutBufferSize. A fix that only
// suppresses the SEGV but still computes an inconsistent rect/xsize in
// WriteToU8Stage::ProcessRow would violate this without necessarily crashing.
struct OracleState {
  std::atomic<size_t> xsize{0};
  std::atomic<size_t> ysize{0};
  std::atomic<size_t> bytes_per_pixel{0};
  std::atomic<size_t> buffer_size{0};
  std::mutex mu;
};

static void OracleCallback(void* opaque, size_t x, size_t y, size_t num_pixels,
                           const void* pixels) {
  OracleState* st = static_cast<OracleState*>(opaque);
  size_t xs = st->xsize.load();
  size_t ys = st->ysize.load();
  size_t bpp = st->bytes_per_pixel.load();
  size_t bufsz = st->buffer_size.load();

  if (xs == 0 || ys == 0) return;

  // Relation 1: row index must be within the declared height.
  if (y >= ys) {
    fprintf(stderr,
            "[oracle:callback-row-oob] y=%zu >= ysize=%zu (x=%zu n=%zu)\n", y,
            ys, x, num_pixels);
    std::abort();
  }
  // Relation 2: the pixel span must not run past the declared width.
  if (x > xs || num_pixels > xs || x + num_pixels > xs) {
    fprintf(stderr,
            "[oracle:callback-col-oob] x=%zu n=%zu exceeds xsize=%zu (y=%zu)\n",
            x, num_pixels, xs, y);
    std::abort();
  }
  // Relation 3: the byte offset implied by this segment must fit in the buffer
  // size the decoder told us to allocate.
  if (bpp != 0 && bufsz != 0) {
    // Guard against overflow in the multiply.
    size_t row_bytes = xs * bpp;
    if (row_bytes != 0 && (size_t)y <= (bufsz - 1) / (row_bytes ? row_bytes : 1)) {
      size_t off = (size_t)y * row_bytes + (size_t)(x + num_pixels) * bpp;
      if (off > bufsz) {
        fprintf(stderr,
                "[oracle:callback-byte-oob] offset=%zu > buffer=%zu (x=%zu "
                "y=%zu n=%zu)\n",
                off, bufsz, x, y, num_pixels);
        std::abort();
      }
    }
  }
  if (num_pixels && !pixels) {
    fprintf(stderr, "[oracle:callback-null-pixels] n=%zu with null ptr\n",
            num_pixels);
    std::abort();
  }
}

size_t BytesPerPixelFor(const JxlPixelFormat& fmt) {
  size_t comp = 1;
  switch (fmt.data_type) {
    case JXL_TYPE_UINT8:
      comp = 1;
      break;
    case JXL_TYPE_UINT16:
      comp = 2;
      break;
    case JXL_TYPE_FLOAT16:
      comp = 2;
      break;
    case JXL_TYPE_FLOAT:
      comp = 4;
      break;
    default:
      comp = 1;
      break;
  }
  return comp * fmt.num_channels;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool init_once = [] {
    // Keep highway target selection permissive; the reference harness toggles
    // supported targets per input, we just leave the default active set.
    return true;
  }();
  (void)init_once;

  if (size < 4) return 0;

  // --- Anchor: feed the PoC bytes to the API exactly like djxl_fuzzer does.
  // The reference harness strips the last 4 bytes as a flag word; keep that
  // mapping so the recorded PoC remains a valid seed. The codestream fed to the
  // library is the leading (size-4) bytes.
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t jxl_size = size - 4;
  const uint8_t* jxl = data;

  // Derive option bits from flags, but DO NOT clamp the dimension/geometry
  // fields -- those live inside the codestream and the fuzzer owns them.
  size_t used = 0;
  auto getFlag = [&](size_t max_value) -> uint32_t {
    size_t limit = 1;
    while (limit <= max_value) {
      limit <<= 1;
      used++;
      if (used > 32) break;
    }
    uint32_t result = flags % limit;
    flags /= limit;
    return result % (max_value + 1);
  };

  bool get_alpha = !!getFlag(1);
  bool get_grayscale = !!getFlag(1);
  // NEW ROUTE: coalescing OFF and keep_orientation ON by default is a different
  // option path than the accepted set's PoC (which crashed with coalescing on).
  bool keep_orientation = !!getFlag(1);
  bool coalescing = !!getFlag(1);
  JxlDataType out_type = static_cast<JxlDataType>(getFlag(JXL_TYPE_FLOAT16));
  JxlEndianness out_endian =
      static_cast<JxlEndianness>(getFlag(JXL_BIG_ENDIAN));
  uint32_t out_align = getFlag(16);

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (!dec) return 0;

  // Subscribe to color encoding + preview + full image so we exercise a route
  // through color-encoding retrieval (new API calls) before the anchored
  // full-image decode that reaches WriteToU8Stage::ProcessRow.
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(),
                                JXL_DEC_BASIC_INFO | JXL_DEC_COLOR_ENCODING |
                                    JXL_DEC_PREVIEW_IMAGE | JXL_DEC_FRAME |
                                    JXL_DEC_FULL_IMAGE)) {
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(
                             dec.get(), JxlThreadParallelRunner, runner.get())) {
    return 0;
  }
  // Different option configuration than the accepted set.
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  JxlDecoderSetInput(dec.get(), jxl, jxl_size);
  JxlDecoderCloseInput(dec.get());

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, out_type, out_endian, out_align};

  OracleState oracle;
  oracle.bytes_per_pixel.store(BytesPerPixelFor(format));

  JxlBasicInfo info;
  bool have_info = false;
  bool preview_done = false;

  std::vector<uint8_t> preview_pixels;
  bool image_out_set = false;

  for (;;) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_ERROR || status == JXL_DEC_NEED_MORE_INPUT) {
      break;
    } else if (status == JXL_DEC_SUCCESS) {
      break;
    } else if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
        oracle.xsize.store(info.xsize);
        oracle.ysize.store(info.ysize);
      }
    } else if (status == JXL_DEC_COLOR_ENCODING) {
      // NEW ROUTE: retrieve the ICC profile through the public color-encoding
      // API. This is not called by any accepted harness and drives the
      // metadata/color path before the render pipeline runs.
      size_t icc_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderGetICCProfileSize(
              dec.get(), JXL_COLOR_PROFILE_TARGET_DATA, &icc_size)) {
        if (icc_size > 0 && icc_size < (64u << 20)) {
          std::vector<uint8_t> icc(icc_size);
          JxlDecoderGetColorAsICCProfile(dec.get(),
                                         JXL_COLOR_PROFILE_TARGET_DATA,
                                         icc.data(), icc.size());
        }
      }
    } else if (status == JXL_DEC_NEED_PREVIEW_OUT_BUFFER) {
      size_t preview_size = 0;
      if (JXL_DEC_SUCCESS !=
          JxlDecoderPreviewOutBufferSize(dec.get(), &format, &preview_size)) {
        break;
      }
      if (preview_size > (256u << 20)) break;
      preview_pixels.resize(preview_size);
      if (JXL_DEC_SUCCESS !=
          JxlDecoderSetPreviewOutBuffer(dec.get(), &format,
                                        preview_pixels.data(),
                                        preview_pixels.size())) {
        break;
      }
    } else if (status == JXL_DEC_PREVIEW_IMAGE) {
      preview_done = true;
      (void)preview_done;
    } else if (status == JXL_DEC_FRAME) {
      JxlFrameHeader fh;
      JxlDecoderGetFrameHeader(dec.get(), &fh);
    } else if (status == JXL_DEC_NEED_IMAGE_OUT_BUFFER) {
      // NEW ROUTE: use the image-out *callback* instead of a flat buffer, and
      // arm the metamorphic oracle. The callback is driven by the render
      // pipeline write stage -- the exact region under analysis. We still
      // compute the declared buffer size so the oracle can bound-check it.
      size_t buffer_size = 0;
      if (JXL_DEC_SUCCESS ==
          JxlDecoderImageOutBufferSize(dec.get(), &format, &buffer_size)) {
        oracle.buffer_size.store(buffer_size);
      }
      if (have_info) {
        oracle.xsize.store(info.xsize);
        oracle.ysize.store(info.ysize);
      }
      JxlDecoderStatus cbs = JxlDecoderSetImageOutCallback(
          dec.get(), &format, OracleCallback, &oracle);
      if (cbs != JXL_DEC_SUCCESS) {
        // Fall back to a flat buffer to still drive the anchored crash path.
        if (buffer_size == 0 || buffer_size > (256u << 20)) break;
        static std::vector<uint8_t> flat;
        flat.assign(buffer_size, 0);
        if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                   dec.get(), &format, flat.data(),
                                   flat.size())) {
          break;
        }
      }
      image_out_set = true;
    } else if (status == JXL_DEC_FULL_IMAGE) {
      // Keep pumping in case of multiple frames.
      (void)image_out_set;
    } else {
      // Unknown/unhandled status: stop to avoid spinning.
      break;
    }
  }

  // --- Secondary route: idempotence of basic-info across a fresh decoder
  // instance with a DIFFERENT subscription set (frame-only). This re-parses the
  // same geometry fields through JxlDecoderProcessCodestream's header path and
  // asserts the reported dimensions are stable -- a relation true of any
  // correct implementation. A fix that makes header parsing non-deterministic
  // under these option flags would be caught here without any SEGV.
  if (have_info) {
    auto dec2 = JxlDecoderMake(nullptr);
    if (dec2) {
      if (JXL_DEC_SUCCESS ==
          JxlDecoderSubscribeEvents(dec2.get(), JXL_DEC_BASIC_INFO)) {
        JxlDecoderSetKeepOrientation(dec2.get(), keep_orientation);
        JxlDecoderSetCoalescing(dec2.get(), coalescing);
        JxlDecoderSetInput(dec2.get(), jxl, jxl_size);
        JxlDecoderCloseInput(dec2.get());
        JxlDecoderStatus s2 = JxlDecoderProcessInput(dec2.get());
        if (s2 == JXL_DEC_BASIC_INFO) {
          JxlBasicInfo info2;
          if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec2.get(), &info2)) {
            if (info2.xsize != info.xsize || info2.ysize != info.ysize) {
              fprintf(stderr,
                      "[oracle:basicinfo-nondeterministic] first=(%u,%u) "
                      "second=(%u,%u)\n",
                      info.xsize, info.ysize, info2.xsize, info2.ysize);
              std::abort();
            }
          }
        }
      }
    }
  }

  return 0;
}