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

extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_) {
        handle_->u4_size = sizeof(iv_obj_t);
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
      }
    }
  }

  ~Codec() {
    if (!handle_) return;
    UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool valid() const { return handle_ != nullptr; }

  void setArchitecture(IVD_ARCH_T arch) {
    if (!handle_) return;
    UWORD32 ip[5] = {static_cast<UWORD32>(sizeof(ip)),
                     IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    UWORD32 ip[6] = {static_cast<UWORD32>(sizeof(ip)),
                     IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
                     static_cast<UWORD32>(mode), 0, 0};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[3] = {static_cast<UWORD32>(sizeof(ip)),
                     IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  // Decode the original, unmodified input in header mode through the
  // decoder's direct entry point before the anchored frame-decode path.
  void decodeHeader(const uint8_t *data, size_t size) {
    if (!handle_) return;
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &base_ip = ip.s_ivd_video_decode_ip_t;
    auto &base_op = op.s_ivd_video_decode_op_t;
    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer = output_;
    base_op.u4_size = sizeof(op);

    isvcd_video_decode(handle_, &ip, &op);
    updateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);
  }

  size_t decodeFrame(const uint8_t *data, size_t size) {
    if (!handle_) return size;
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &base_ip = ip.s_ivd_video_decode_ip_t;
    auto &base_op = op.s_ivd_video_decode_op_t;
    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer = output_;
    base_op.u4_size = sizeof(op);

    isvcd_api_function(handle_, &ip, &op);

    // Preserve the reference harness's resolution-change reset and replay
    // with precisely the same stream pointer and byte count.
    if (IVD_RES_CHANGED == (base_op.u4_error_code & 0xff)) {
      reset();
      base_op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }

    const size_t consumed =
        base_op.u4_num_bytes_consumed ? base_op.u4_num_bytes_consumed : 4;
    updateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);
    return consumed;
  }

 private:
  void updateOutput(UWORD32 width, UWORD32 height) {
    if (!width || !height || (width == width_ && height == height_)) return;
    width_ = width;
    height_ = height;

    // Keep application-owned output buffers live until after decoder deletion.
    // Decline exceptionally large dimensions rather than advertise an
    // undersized allocation to the decoder.
    if (width > 2048 || height > 2048) return;
    const size_t bytes = static_cast<size_t>(width) * height * 4 + 4096;
    for (unsigned i = 0; i < 3; ++i) {
      buffers_[i].reset(new uint8_t[bytes]());
      output_.pu1_bufs[i] = buffers_[i].get();
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
    output_.u4_num_bufs = 3;
  }

  // Declared before buffers_ so the buffers outlive the destructor's DELETE.
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
  std::unique_ptr<uint8_t[]> buffers_[3];
};

void DecodeStream(Codec &codec, const uint8_t *data, size_t size) {
  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < size; ++calls) {
    const size_t consumed = codec.decodeFrame(data + offset, size - offset);
    offset += std::min(consumed, size - offset);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16 || size > 1024 * 1024) return 0;

  // These positions retain the reference target's option-byte mapping.
  Codec codec(kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))]);
  if (!codec.valid()) return 0;
  codec.setArchitecture(
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))]);

  codec.setMode(IVD_DECODE_HEADER);
  codec.decodeHeader(data, size);
  codec.setMode(IVD_DECODE_FRAME);

  // Anchor: no prefix is consumed, translated, or inserted. In particular,
  // the recorded PoC reaches VIDEO_DECODE with its original (data, size).
  DecodeStream(codec, data, size);

  // On a build that survives the anchor, exercise a separate CABAC
  // enhancement-layer B-slice candidate. The slice header selects B
  // (ue(v) slice_type = 1); the original bytes supply the complete range of
  // CABAC and reference/motion syntax that follows it.
  static const uint8_t kSubsetSpsAndCabacPps[] = {
      0, 0, 0, 1, 0x6f, 0x53, 0, 0x1e, 0x89, 0x8b, 0x60,
      0x28, 0x02, 0xdd, 0x80, 0x80,
      0, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80};
  static const uint8_t kSvcBSlice[] = {
      0, 0, 0, 1, 0x74, 0x80, 0x90, 0x07, 0xa8};

  std::vector<uint8_t> variant;
  variant.reserve(sizeof(kSubsetSpsAndCabacPps) + sizeof(kSvcBSlice) +
                  std::min(size, static_cast<size_t>(4096)));
  variant.insert(variant.end(), kSubsetSpsAndCabacPps,
                 kSubsetSpsAndCabacPps + sizeof(kSubsetSpsAndCabacPps));
  variant.insert(variant.end(), kSvcBSlice,
                 kSvcBSlice + sizeof(kSvcBSlice));
  variant.insert(variant.end(), data, data + std::min(size, size_t{4096}));

  Codec b_slice(kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))]);
  if (b_slice.valid()) {
    b_slice.setArchitecture(
        kArchitectures[data[8] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))]);
    b_slice.setMode(IVD_DECODE_HEADER);
    b_slice.decodeHeader(variant.data(), variant.size());
    b_slice.setMode(IVD_DECODE_FRAME);
    DecodeStream(b_slice, variant.data(), variant.size());
  }
  return 0;
}