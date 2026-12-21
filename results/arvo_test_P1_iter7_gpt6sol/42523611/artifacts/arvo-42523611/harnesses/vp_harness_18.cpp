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

/* This function is defined in the decoder but is not declared by isvcd.h. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kStreamOffset = 10;
constexpr unsigned kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

class Bits {
 public:
  void Bit(unsigned value) {
    if (bits_ == 0) bytes_.push_back(0);
    bytes_.back() |= (value & 1U) << (7 - bits_);
    bits_ = (bits_ + 1) & 7;
  }

  void Fixed(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void UE(unsigned value) {
    const uint64_t code = static_cast<uint64_t>(value) + 1;
    unsigned length = 0;
    for (uint64_t n = code; n; n >>= 1) ++length;
    for (unsigned i = 1; i < length; ++i) Bit(0);
    for (unsigned i = length; i != 0; --i)
      Bit(static_cast<unsigned>(code >> (i - 1)));
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void Trailing() {
    Bit(1);
    while (bits_) Bit(0);
  }

  void ByteAlign() {
    Bit(1);
    while (bits_) Bit(0);
  }

  const std::vector<uint8_t> &Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned bits_ = 0;
};

void AppendNal(std::vector<uint8_t> &out, const uint8_t *header,
               size_t header_size, const std::vector<uint8_t> &rbsp) {
  out.insert(out.end(), {0, 0, 0, 1});
  out.insert(out.end(), header, header + header_size);
  unsigned zeros = 0;
  for (uint8_t c : rbsp) {
    if (zeros >= 2 && c <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(c);
    zeros = c == 0 ? zeros + 1 : 0;
  }
}

/* A small, frame-coded SVC stream. The B-slice reference counts and CABAC
 * payload remain controlled by the input, including values the decoder
 * should reject. The original input is decoded separately and unchanged. */
std::vector<uint8_t> MakeBSlice(const uint8_t *data, size_t size) {
  auto byte = [&](size_t i) -> unsigned { return i < size ? data[i] : 0; };
  std::vector<uint8_t> out;

  auto sps = [](bool subset) {
    Bits b;
    b.Fixed(subset ? 83 : 66, 8);
    b.Fixed(0, 8);
    b.Fixed(30, 8);
    b.UE(0);  // seq_parameter_set_id
    if (subset) {
      b.UE(1);  // chroma_format_idc
      b.UE(0);
      b.UE(0);
      b.Bit(0);
      b.Bit(0);
    }
    b.UE(0);  // log2_max_frame_num_minus4
    b.UE(0);  // pic_order_cnt_type
    b.UE(0);  // log2_max_pic_order_cnt_lsb_minus4
    b.UE(2);  // num_ref_frames
    b.Bit(0);
    b.UE(1);  // two macroblocks wide
    b.UE(1);  // two macroblocks high
    b.Bit(1); // frame_mbs_only_flag
    b.Bit(1); // direct_8x8_inference_flag
    b.Bit(0); // frame_cropping_flag
    b.Bit(0); // vui_parameters_present_flag
    if (subset) {
      b.Bit(0);      // inter-layer deblocking filter control
      b.Fixed(0, 2); // extended_spatial_scalability_idc
      b.Bit(0);      // chroma_phase_x_plus1_flag
      b.Fixed(0, 2); // chroma_phase_y_plus1
      b.Bit(0);      // seq_tcoeff_level_prediction_flag
      b.Bit(0);      // slice_header_restriction_flag
      b.Bit(0);      // svc_vui_parameters_present_flag
      b.Bit(0);      // additional_extension2_flag
    }
    b.Trailing();
    return b.Bytes();
  };

  const uint8_t base_sps[] = {0x67};
  const uint8_t subset_sps[] = {0x6f};
  AppendNal(out, base_sps, sizeof(base_sps), sps(false));
  AppendNal(out, subset_sps, sizeof(subset_sps), sps(true));

  Bits pps;
  pps.UE(0);  // pic_parameter_set_id
  pps.UE(0);  // seq_parameter_set_id
  pps.Bit(1); // CABAC
  pps.Bit(0); // bottom_field_pic_order_in_frame_present_flag
  pps.UE(0);  // num_slice_groups_minus1
  pps.UE(1);  // num_ref_idx_l0_default_active_minus1
  pps.UE(1);  // num_ref_idx_l1_default_active_minus1
  pps.Bit(0);
  pps.Fixed(0, 2);
  pps.SE(0);
  pps.SE(0);
  pps.SE(0);
  pps.Bit(1); // deblocking_filter_control_present_flag
  pps.Bit(0);
  pps.Bit(0);
  pps.Trailing();
  const uint8_t pps_header[] = {0x68};
  AppendNal(out, pps_header, sizeof(pps_header), pps.Bytes());

  Bits base;
  base.UE(0); // first_mb_in_slice
  base.UE(2); // I slice
  base.UE(0); // PPS
  base.Fixed(0, 4);
  base.UE(0); // idr_pic_id
  base.Fixed(0, 4);
  base.Bit(0);
  base.Bit(0);
  base.SE(0);
  base.UE(1); // disable_deblocking_filter_idc
  base.ByteAlign();
  std::vector<uint8_t> base_rbsp = base.Bytes();
  for (size_t i = kStreamOffset; i < size && i < kStreamOffset + 256; ++i)
    base_rbsp.push_back(data[i]);
  const uint8_t idr_header[] = {0x65};
  AppendNal(out, idr_header, sizeof(idr_header), base_rbsp);

  Bits b;
  b.UE(0); // first_mb_in_slice
  b.UE(1); // B slice, rather than the observed P-slice path
  b.UE(0); // PPS
  b.Fixed(1, 4);
  b.Fixed(1, 4);
  b.Bit(byte(0) & 1); // direct_spatial_mv_pred_flag
  const bool override_refs = (byte(1) & 1) != 0;
  b.Bit(override_refs);
  if (override_refs) {
    b.UE(byte(2)); // full fuzz-controlled L0 range
    b.UE(byte(3)); // full fuzz-controlled L1 range
  }
  b.Bit(0); // ref_pic_list_reordering_flag_l0
  b.Bit(0); // ref_pic_list_reordering_flag_l1
  b.UE(byte(4)); // cabac_init_idc: leave invalid values to the decoder
  b.SE(static_cast<int>(byte(5)) - 128);
  b.UE(1); // disable_deblocking_filter_idc
  b.ByteAlign();
  std::vector<uint8_t> b_rbsp = b.Bytes();
  const size_t payload = std::min(size, static_cast<size_t>(4096));
  b_rbsp.insert(b_rbsp.end(), data, data + payload);
  const uint8_t svc_b_header[] = {
      0x14, // non-reference CODED_SLICE_EXTENSION_NAL
      0x80, // SVC extension, non-IDR
      0x90, // no inter-layer prediction, dependency_id = 1
      0x07  // output flag and reserved bits
  };
  AppendNal(out, svc_b_header, sizeof(svc_b_header), b_rbsp);
  return out;
}

class Decoder {
 public:
  bool Init(IV_COLOR_FORMAT_T format) {
    if (handle_) return true;
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return Allocate(1920, 1080);
  }

  void Reset() {
    if (!handle_) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
    retired_.clear();
  }

  void Mode(IVD_VIDEO_DECODE_MODE_T mode) {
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

  void Options(unsigned arch, unsigned layer) {
    /* Use the control command's word layout without inventing a type not
     * present in the public SVC header. */
    UWORD32 processor[5] = {
        sizeof(processor), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
        arch, 0};
    UWORD32 processor_op[2] = {sizeof(processor_op), 0};
    isvcd_api_function(handle_, processor, processor_op);

    UWORD32 target[4] = {
        sizeof(target), IVD_CMD_VIDEO_CTL, ISVCD_CMD_CTL_SET_TGT_LAYER,
        layer};
    UWORD32 target_op[2] = {sizeof(target_op), 0};
    isvcd_api_function(handle_, target, target_op);
  }

  ivd_video_decode_op_t Decode(const uint8_t *data, size_t size,
                               bool direct, size_t *consumed = nullptr) {
    ivd_video_decode_ip_t ip{};
    /* isvcd_video_decode clears the larger SVC output structure. Allocate
     * that actual structure even when inspecting its IVD prefix. */
    isvcd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(std::min<size_t>(size, UINT32_MAX));
    ip.s_out_buffer = output_;
    op.s_ivd_video_decode_op_t.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    ivd_video_decode_op_t result = op.s_ivd_video_decode_op_t;
    if (result.u4_pic_wd && result.u4_pic_ht &&
        (result.u4_pic_wd != width_ || result.u4_pic_ht != height_))
      Allocate(result.u4_pic_wd, result.u4_pic_ht);
    if (consumed) {
      *consumed = result.u4_num_bytes_consumed;
      if (!*consumed) *consumed = 4;
    }
    return result;
  }

 private:
  bool Allocate(UWORD32 width, UWORD32 height) {
    if (!width || !height || width > 10240 || height > 10240) return false;
    const size_t pixels = static_cast<size_t>(width) * height;
    if (pixels > static_cast<size_t>(64) * 1024 * 1024) return false;
    const size_t bytes = pixels * 4;
    for (unsigned i = 0; i < 3; ++i) {
      if (capacity_[i] < bytes) {
        std::unique_ptr<uint8_t[]> next(new uint8_t[bytes]);
        if (buffers_[i]) retired_.push_back(std::move(buffers_[i]));
        buffers_[i] = std::move(next);
        capacity_[i] = bytes;
      }
      output_.pu1_bufs[i] = buffers_[i].get();
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(capacity_[i]);
    }
    output_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
    return true;
  }

  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  std::unique_ptr<uint8_t[]> buffers_[3];
  std::vector<std::unique_ptr<uint8_t[]>> retired_;
  size_t capacity_[3] = {};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= kStreamOffset + 16) return 0;

  static const IV_COLOR_FORMAT_T formats[] = {
      IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
      IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
  static const IVD_ARCH_T architectures[] = {
      ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
      ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
      ARCH_X86_SSE42};

  const auto format = formats[data[6] % (sizeof(formats) / sizeof(formats[0]))];
  const auto arch =
      architectures[data[8] % (sizeof(architectures) / sizeof(architectures[0]))];
  const unsigned layer = data[9] % 2;

  static Decoder variant;
  static Decoder anchored;

  /* Exercise the separate, direct SVC decode entry point on a constructed
   * CABAC enhancement-layer B slice before the PoC's anchored decode. */
  if (variant.Init(format)) {
    variant.Reset();
    variant.Options(arch, layer);
    const std::vector<uint8_t> b_slice = MakeBSlice(data, size);
    variant.Mode(IVD_DECODE_HEADER);
    variant.Decode(b_slice.data(), b_slice.size(), true);
    variant.Mode(IVD_DECODE_FRAME);
    variant.Decode(b_slice.data(), b_slice.size(), true);
  }

  if (!anchored.Init(format)) return 0;
  anchored.Reset();
  anchored.Options(arch, layer);

  /* Preserve the reference harness's control-byte offset and feed the
   * original stream bytes unchanged, first for headers and then for frames. */
  const uint8_t *stream = data + kStreamOffset;
  const size_t stream_size = size - kStreamOffset;
  anchored.Mode(IVD_DECODE_HEADER);
  anchored.Decode(stream, stream_size, false);
  anchored.Mode(IVD_DECODE_FRAME);

  size_t offset = 0;
  for (unsigned call = 0; call < kMaxDecodeCalls && offset < stream_size;
       ++call) {
    size_t consumed = 0;
    ivd_video_decode_op_t result =
        anchored.Decode(stream + offset, stream_size - offset, false,
                        &consumed);
    if ((result.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      anchored.Reset();
      anchored.Mode(IVD_DECODE_FRAME);
      anchored.Decode(stream + offset, stream_size - offset, false,
                      &consumed);
    }
    offset += std::min(consumed, stream_size - offset);
  }
  return 0;
}