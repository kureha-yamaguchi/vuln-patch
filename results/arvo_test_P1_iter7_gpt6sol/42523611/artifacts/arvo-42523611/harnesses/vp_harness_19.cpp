#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <memory>
#include "ih264_typedefs.h"
#include "ithread.h"
#include "iv.h"
#include "ivd.h"
#include "ih264d.h"
#include "isvcd.h"

#include <vector>

/* This entry point is defined in the decoder but is not declared by isvcd.h. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kControlBytes = 10;
constexpr size_t kMaxDecodeCalls = 100;

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *buffer = nullptr;
  if (posix_memalign(&buffer, alignment, size) != 0) return nullptr;
  return buffer;
}

void iv_aligned_free(void *, void *buffer) { free(buffer); }

struct DecodeOutput {
  ivd_video_decode_op_t dec{};
  /* isvcd_video_decode clears its extended output structure, even when the
   * caller supplies the base IVD output size. Keep that storage in bounds. */
  uint8_t svc_storage[4096]{};
};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};

    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS)
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);

    if (handle_) allocateOutput(1920, 1080);
  }

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[2] = {sizeof(op), 0};
      isvcd_api_function(handle_, ip, op);
    }
    for (void *buffer : buffers_) free(buffer);
  }

  bool valid() const { return handle_ != nullptr && output_.u4_num_bufs != 0; }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!valid()) return;
    UWORD32 ip[7] = {
        sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
        0,          0,                 0,
        static_cast<UWORD32>(mode)};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setArchitecture(IVD_ARCH_T architecture) {
    if (!valid()) return;
    UWORD32 ip[6] = {sizeof(ip),
                     IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(architecture),
                     0,
                     0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!valid()) return;
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  DecodeOutput decode(const uint8_t *data, size_t size, bool direct) {
    DecodeOutput result{};
    if (!valid() || size > UINT32_MAX) return result;

    ivd_video_decode_ip_t ip{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = output_;
    result.dec.u4_size = sizeof(result.dec);

    if (direct)
      isvcd_video_decode(handle_, &ip, &result);
    else
      isvcd_api_function(handle_, &ip, &result);

    if (result.dec.u4_pic_wd && result.dec.u4_pic_ht &&
        (result.dec.u4_pic_wd != width_ ||
         result.dec.u4_pic_ht != height_)) {
      allocateOutput(result.dec.u4_pic_wd, result.dec.u4_pic_ht);
    }
    return result;
  }

  void decodeFrames(const uint8_t *data, size_t size, bool direct) {
    size_t offset = 0;
    for (size_t calls = 0; calls < kMaxDecodeCalls && offset < size; ++calls) {
      DecodeOutput result = decode(data + offset, size - offset, direct);

      if ((result.dec.u4_error_code & 0xff) == IVD_RES_CHANGED) {
        reset();
        setMode(IVD_DECODE_FRAME);
        result = decode(data + offset, size - offset, direct);
      }

      size_t consumed = result.dec.u4_num_bytes_consumed;
      if (!consumed) consumed = 4;
      offset += std::min(consumed, size - offset);
    }
  }

 private:
  void allocateOutput(UWORD32 width, UWORD32 height) {
    /* Do not let corrupt dimensions turn a small fuzz input into an
     * unbounded allocation. Keep the previous, valid output if allocation
     * fails. */
    if (!width || !height || width > 4096 || height > 4096) return;
    const size_t pixels = static_cast<size_t>(width) * height;
    void *next[3] = {
        malloc(pixels), malloc(pixels), malloc(pixels)};
    if (!next[0] || !next[1] || !next[2]) {
      for (void *buffer : next) free(buffer);
      return;
    }

    for (size_t i = 0; i < 3; ++i) {
      free(buffers_[i]);
      buffers_[i] = next[i];
      output_.pu1_bufs[i] = static_cast<UWORD8 *>(next[i]);
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(pixels);
    }
    output_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
  }

  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  void *buffers_[3] = {};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

/* Preserve the seed's Annex-B stream, including its parameter sets. Where
 * it contains an SVC coded-slice-extension NAL starting at MB zero, change
 * only the Exp-Golomb slice_type to B; the remaining CABAC bytes stay fuzzed. */
std::vector<uint8_t> makeBSliceVariant(const uint8_t *data, size_t size) {
  std::vector<uint8_t> variant(data, data + size);
  for (size_t i = 0; i + 9 < variant.size(); ++i) {
    size_t prefix = 0;
    if (variant[i] == 0 && variant[i + 1] == 0) {
      if (variant[i + 2] == 1)
        prefix = 3;
      else if (variant[i + 2] == 0 && variant[i + 3] == 1)
        prefix = 4;
    }
    if (!prefix || i + prefix + 4 >= variant.size()) continue;

    const size_t nal = i + prefix;
    if ((variant[nal] & 0x1f) != 20) continue;
    const size_t slice = nal + 4;  // NAL header and three SVC extension bytes.
    if ((variant[slice] & 0x80) == 0) continue;  // first_mb_in_slice != 0
    variant[slice] =
        static_cast<uint8_t>((variant[slice] & 0x0f) | 0xa0);
    break;
  }
  return variant;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= kControlBytes || size > (2u << 20)) return 0;

  static const IV_COLOR_FORMAT_T formats[] = {
      IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
      IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
  static const IVD_ARCH_T architectures[] = {
      ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
      ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
      ARCH_X86_SSE42};

  const IV_COLOR_FORMAT_T format = formats[data[6] % 6];
  const IVD_ARCH_T architecture = architectures[data[8] % 7];
  const uint8_t *stream = data + kControlBytes;
  const size_t streamSize = size - kControlBytes;

  /* Exercise the distinct direct video-decode entry point on a CABAC
   * enhancement-layer B-slice candidate before the original seed path. */
  {
    std::vector<uint8_t> bSlice = makeBSliceVariant(stream, streamSize);
    Codec probe(format);
    if (probe.valid()) {
      probe.setArchitecture(architecture);
      probe.setMode(IVD_DECODE_HEADER);
      probe.decode(bSlice.data(), bSlice.size(), true);
      probe.setMode(IVD_DECODE_FRAME);
      probe.reset();
      probe.setMode(IVD_DECODE_FRAME);
      probe.decodeFrames(bSlice.data(), bSlice.size(), true);
    }
  }

  /* Anchor: pass the entire, unmodified post-control stream to the public
   * API. In particular, do not consume a length field or re-encode NALs. */
  Codec codec(format);
  if (!codec.valid()) return 0;
  codec.setArchitecture(architecture);
  codec.setMode(IVD_DECODE_HEADER);
  codec.decode(stream, streamSize, false);
  codec.setMode(IVD_DECODE_FRAME);
  codec.decodeFrames(stream, streamSize, false);
  return 0;
}