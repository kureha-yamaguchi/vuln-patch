#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "hwy/targets.h"
#include "jxl/decode.h"
#include "jxl/decode_cxx.h"
#include "jxl/thread_parallel_runner.h"
#include "jxl/thread_parallel_runner_cxx.h"

// H5 route: drive the SAME PoC bytes into the decoder, but reach the render
// pipeline region through the RESIZABLE-chunk / partial-flush path that no
// accepted harness exercises, and add an independent ORACLE:
// JxlDecoderImageOutBufferSize must equal the pixel count implied by the basic
// info and pixel format. The render pipeline's RenderRect computes xsize from
// frame geometry (frame_dimensions_.xsize_upsampled, channel shifts); if that
// geometry is inconsistent with the allocated output buffer, the reported
// out-buffer size will disagree with info.xsize*info.ysize*bytes_per_pixel.
// A correct implementation keeps these consistent; a mismatch is a sibling of
// the same geometry-consistency bug that makes ProcessRow's SIMD Load read OOB.
//
// Byte-to-API mapping for the PoC is kept EXACTLY as the reference harness:
// (data, size) is handed to JxlDecoderSetInput unchanged, with no prefix
// consumed and no re-encoding. We diverge only in the DECODE DRIVING: we feed
// the input in growing chunks (streaming) and call JxlDecoderFlushImage at
// each image-out boundary, driving the early-flush render path, and we add the
// out-buffer-size oracle.

namespace {

bool BytesPerPixel(const JxlPixelFormat& format, const JxlBasicInfo& info,
                   size_t* out) {
  size_t sample_bytes = 0;
  switch (format.data_type) {
    case JXL_TYPE_UINT8:
      sample_bytes = 1;
      break;
    case JXL_TYPE_UINT16:
      sample_bytes = 2;
      break;
    case JXL_TYPE_FLOAT16:
      sample_bytes = 2;
      break;
    case JXL_TYPE_FLOAT:
      sample_bytes = 4;
      break;
    default:
      return false;
  }
  (void)info;
  *out = sample_bytes * format.num_channels;
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4) return 0;

  // Carve option bits from the tail, mirroring the reference harness getFlag
  // style so the PoC's flag byte semantics stay compatible, but drive a
  // different path (resizable runner + streaming + explicit flush).
  uint32_t flags = 0;
  memcpy(&flags, data + size - 4, 4);
  size_t payload_size = size - 4;  // the codestream the reference harness sees

  bool get_alpha = (flags & 1);
  bool get_grayscale = (flags >> 1) & 1;
  bool keep_orientation = (flags >> 5) & 1;
  bool coalescing = (flags >> 6) & 1;
  JxlDataType output_type =
      static_cast<JxlDataType>((flags >> 7) % (JXL_TYPE_FLOAT16 + 1));
  JxlEndianness output_endianness =
      static_cast<JxlEndianness>((flags >> 10) % (JXL_BIG_ENDIAN + 1));
  size_t output_align = (flags >> 12) % 17;

  const auto targets = hwy::SupportedAndGeneratedTargets();
  if (!targets.empty()) {
    hwy::SetSupportedTargetsForTest(targets[(flags >> 16) % targets.size()]);
  }

  size_t num_threads =
      std::min<size_t>(2, JxlThreadParallelRunnerDefaultNumWorkerThreads());
  auto runner = JxlThreadParallelRunnerMake(nullptr, num_threads);

  auto dec = JxlDecoderMake(nullptr);
  if (JXL_DEC_SUCCESS !=
      JxlDecoderSubscribeEvents(dec.get(), JXL_DEC_BASIC_INFO |
                                               JXL_DEC_COLOR_ENCODING |
                                               JXL_DEC_FRAME |
                                               JXL_DEC_FULL_IMAGE)) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }
  if (JXL_DEC_SUCCESS != JxlDecoderSetParallelRunner(dec.get(),
                                                     JxlThreadParallelRunner,
                                                     runner.get())) {
    hwy::SetSupportedTargetsForTest(0);
    return 0;
  }
  JxlDecoderSetKeepOrientation(dec.get(), keep_orientation);
  JxlDecoderSetCoalescing(dec.get(), coalescing);

  uint32_t channels = (get_grayscale ? 1 : 3) + (get_alpha ? 1 : 0);
  JxlPixelFormat format = {channels, output_type, output_endianness,
                           output_align};

  JxlBasicInfo info;
  bool have_info = false;
  std::vector<uint8_t> image_buf;

  // STREAMING / partial-flush route: feed the PoC codestream in growing
  // chunks and call JxlDecoderFlushImage at each FULL_IMAGE boundary. This
  // drives FrameDecoder::Flush -> ModularFrameDecoder::FinalizeDecoding ->
  // LowMemoryRenderPipeline::ProcessBuffers -> RenderRect along the early,
  // incomplete-AC flush path (the H5/H2 geometry-consistency region) rather
  // than the single-shot full decode the reference harness uses.
  size_t fed = 0;
  // Start with a small chunk so flush is exercised before the frame is
  // complete; grow geometrically. Minimum one byte to make progress.
  size_t chunk = payload_size > 64 ? payload_size / 8 : payload_size;
  if (chunk == 0) chunk = payload_size;

  for (int iter = 0; iter < 4096; ++iter) {
    JxlDecoderStatus status = JxlDecoderProcessInput(dec.get());

    if (status == JXL_DEC_NEED_MORE_INPUT) {
      if (fed >= payload_size) {
        JxlDecoderCloseInput(dec.get());
        // Try once more to let it finalize/flush, then stop.
        status = JxlDecoderProcessInput(dec.get());
        if (status == JXL_DEC_NEED_MORE_INPUT ||
            status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
          break;
        }
        // fall through to process the returned status below
      } else {
        size_t next = fed + chunk;
        if (next > payload_size) next = payload_size;
        // Release and re-set the whole span up to 'next' (the decoder keeps
        // referencing the same backing buffer, so passing the prefix is safe).
        JxlDecoderReleaseInput(dec.get());
        if (JXL_DEC_SUCCESS !=
            JxlDecoderSetInput(dec.get(), data, next)) {
          break;
        }
        fed = next;
        if (fed >= payload_size) {
          JxlDecoderCloseInput(dec.get());
        }
        chunk = chunk < (payload_size ? payload_size : 1) ? chunk * 2 : chunk;
        continue;
      }
    }

    if (status == JXL_DEC_BASIC_INFO) {
      if (JXL_DEC_SUCCESS == JxlDecoderGetBasicInfo(dec.get(), &info)) {
        have_info = true;
      }
      continue;
    }

    if (status == JXL_DEC_COLOR_ENCODING) {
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

      // ORACLE: the reported out-buffer size must be consistent with the
      // geometry reported in basic info. This is the same geometry-consistency
      // invariant that RenderRect/ProcessRow rely on when deriving xsize for
      // the SIMD Load. A disagreement here is a sibling symptom of the root
      // cause that does not require the SIMD read to fault first.
      if (have_info) {
        size_t bpp = 0;
        if (BytesPerPixel(format, info, &bpp)) {
          // Minimum tightly-packed size (no alignment padding). Row padding
          // only ever adds bytes, so buffer_size must be >= the packed size.
          // 64-bit multiply guarded against overflow.
          uint64_t packed = static_cast<uint64_t>(info.xsize) *
                            static_cast<uint64_t>(info.ysize) *
                            static_cast<uint64_t>(bpp);
          if (info.xsize != 0 && info.ysize != 0 && bpp != 0 &&
              packed / (static_cast<uint64_t>(info.ysize) * bpp) ==
                  static_cast<uint64_t>(info.xsize)) {
            if (static_cast<uint64_t>(buffer_size) < packed) {
              fprintf(stderr,
                      "[oracle:outbuf_too_small] reported out-buffer %zu < "
                      "packed %llu for %ux%u bpp=%zu\n",
                      buffer_size,
                      (unsigned long long)packed, info.xsize, info.ysize, bpp);
              std::abort();
            }
          }
        }
      }

      if (buffer_size == 0 || buffer_size > (size_t(1) << 30)) {
        break;
      }
      image_buf.assign(buffer_size, 0);
      if (JXL_DEC_SUCCESS != JxlDecoderSetImageOutBuffer(
                                 dec.get(), &format, image_buf.data(),
                                 image_buf.size())) {
        break;
      }
      // Drive the early-flush render path explicitly: force the render
      // pipeline to produce the partially-decoded image now.
      JxlDecoderFlushImage(dec.get());
      continue;
    }

    if (status == JXL_DEC_FULL_IMAGE) {
      // Flush again to re-run the render pipeline over the same geometry.
      JxlDecoderFlushImage(dec.get());
      continue;
    }

    if (status == JXL_DEC_SUCCESS || status == JXL_DEC_ERROR) {
      break;
    }

    // Unknown / unhandled status: stop to keep per-input work bounded.
    break;
  }

  hwy::SetSupportedTargetsForTest(0);
  return 0;
}