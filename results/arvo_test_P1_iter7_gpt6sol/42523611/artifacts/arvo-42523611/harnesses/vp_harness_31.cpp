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

/* The SVC implementation's decode entry point is defined in isvcd_api.c. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kPayloadOffset = 10;
constexpr unsigned kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) : format_(format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS)
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
  }

  ~Decoder() {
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
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.e_vid_dec_mode = mode;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  void reset() {
    if (!handle_) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  /*
   * This is deliberately a separate, direct route into SVC video decoding.
   * Its output is the full SVC output structure: the implementation clears
   * more than an ivd_video_decode_op_t.
   */
  void decode(const uint8_t *data, size_t size, bool direct,
              size_t *consumed) {
    *consumed = 0;
    if (!handle_ || size > UINT32_MAX) return;

    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ivd_video_decode_ip_t &base = ip.s_ivd_video_decode_ip_t;
    base.u4_size = sizeof(ivd_video_decode_ip_t);
    base.e_cmd = IVD_CMD_VIDEO_DECODE;
    base.u4_ts = 0;
    base.pv_stream_buffer = const_cast<uint8_t *>(data);
    base.u4_num_Bytes = static_cast<UWORD32>(size);
    base.s_out_buffer = output_;
    op.s_ivd_video_decode_op_t.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
    if ((result.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      op = {};
      op.s_ivd_video_decode_op_t.u4_size = sizeof(op);
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    }

    ivd_video_decode_op_t &final_result = op.s_ivd_video_decode_op_t;
    *consumed = final_result.u4_num_bytes_consumed;
    if (!*consumed) *consumed = 4;

    if (final_result.u4_pic_wd && final_result.u4_pic_ht)
      allocateOutput(final_result.u4_pic_wd, final_result.u4_pic_ht);
  }

 private:
  void allocateOutput(UWORD32 width, UWORD32 height) {
    width = std::min(width, static_cast<UWORD32>(10240));
    height = std::min(height, static_cast<UWORD32>(10240));
    if (width == width_ && height == height_) return;

    const size_t pixels = static_cast<size_t>(width) * height;
    if (!pixels || pixels > 32 * 1024 * 1024) return;

    /* Keep every plane valid until the decoder handle has been deleted. */
    for (unsigned i = 0; i < 3; ++i) {
      const size_t capacity = pixels * 2 + 64;
      planes_[i].reset(new uint8_t[capacity]);
      output_.pu1_bufs[i] = planes_[i].get();
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(capacity);
    }
    output_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
  }

  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  std::unique_ptr<uint8_t[]> planes_[3];
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

void DecodeRemaining(Decoder &decoder, const uint8_t *data, size_t size) {
  size_t offset = 0;
  for (unsigned call = 0; call < kMaxDecodeCalls && size - offset > 16;
       ++call) {
    size_t consumed = 0;
    decoder.decode(data + offset, size - offset, false, &consumed);
    offset += std::min(consumed, size - offset);
  }
}

std::vector<uint8_t> MakeBSliceVariant(const uint8_t *payload,
                                       size_t payload_size,
                                       const uint8_t *controls) {
  std::vector<uint8_t> variant(payload, payload + payload_size);

  /*
   * Preserve the seed's parameter sets and pictures, then add a separate
   * SVC extension NAL. The first slice-header byte encodes first_mb = 0,
   * slice_type = B and pps_id = 0. Fuzz bytes supply the remaining header,
   * reference-selection, motion and CABAC syntax without clamping.
   */
  const uint8_t extension[] = {
      0x00, 0x00, 0x00, 0x01, 0x74, 0x80, 0x02, 0x80, 0xa8};
  variant.insert(variant.end(), extension,
                 extension + sizeof(extension));
  variant.push_back(controls[0]);
  variant.push_back(controls[1]);
  variant.push_back(controls[2]);
  variant.push_back(controls[3]);
  const size_t tail = std::min(payload_size, static_cast<size_t>(2048));
  variant.insert(variant.end(), payload + payload_size - tail,
                 payload + payload_size);
  return variant;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= kPayloadOffset + 16 || size > 1024 * 1024) return 0;

  /*
   * The reference target consumes these ten control bytes before presenting
   * the remaining, unmodified Annex-B bytes to the decoder. In particular,
   * the seeded input has its first start code at data + 10.
   */
  const uint8_t *payload = data + kPayloadOffset;
  const size_t payload_size = size - kPayloadOffset;
  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const IVD_ARCH_T architecture =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  Decoder decoder(format);
  if (!decoder.valid()) return 0;
  decoder.setArchitecture(architecture);
  decoder.setMode(IVD_DECODE_HEADER);

  /* New route first: a real decode of the seed bytes through the SVC entry. */
  size_t consumed = 0;
  decoder.decode(payload, payload_size, true, &consumed);

  decoder.setMode(IVD_DECODE_FRAME);
  DecodeRemaining(decoder, payload, payload_size);

  /* On a build that survives the anchored sequence, exercise CABAC B input
   * after reset and reinitialisation, still using real decoder calls. */
  std::vector<uint8_t> b_slice =
      MakeBSliceVariant(payload, payload_size, data);
  decoder.reset();
  decoder.setMode(IVD_DECODE_HEADER);
  decoder.decode(b_slice.data(), b_slice.size(), true, &consumed);
  decoder.setMode(IVD_DECODE_FRAME);
  DecodeRemaining(decoder, b_slice.data(), b_slice.size());

  return 0;
}