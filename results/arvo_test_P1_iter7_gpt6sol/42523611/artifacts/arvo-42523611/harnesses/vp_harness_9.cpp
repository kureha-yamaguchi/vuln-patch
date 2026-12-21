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

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void iv_aligned_free(void *, void *p) { free(p); }

namespace {

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned pending = 0;
  unsigned count = 0;

  void bit(unsigned value) {
    pending = (pending << 1) | (value & 1);
    if (++count == 8) {
      bytes.push_back(static_cast<uint8_t>(pending));
      pending = count = 0;
    }
  }

  void bits(uint32_t value, unsigned width) {
    for (unsigned i = width; i != 0; --i) bit(value >> (i - 1));
  }

  void ue(uint32_t value) {
    uint64_t code = uint64_t(value) + 1;
    unsigned width = 0;
    for (uint64_t v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    for (unsigned i = width; i != 0; --i) bit(code >> (i - 1));
  }

  void se(int32_t value) {
    ue(value <= 0 ? uint32_t(-int64_t(value) * 2)
                  : uint32_t(int64_t(value) * 2 - 1));
  }

  void align() {
    while (count) bit(0);
  }

  void finish() {
    bit(1);  // rbsp_stop_one_bit
    align();
  }
};

void appendNal(std::vector<uint8_t> &out, uint8_t header,
               const Bits &rbsp, bool svc = false) {
  out.insert(out.end(), {0, 0, 1, header});
  if (svc) {
    // svc_extension_flag, dependency_id=1, quality_id=0,
    // no_inter_layer_pred_flag=1.
    out.insert(out.end(), {0x80, 0x90, 0x07});
  }

  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

Bits makeSps(bool subset) {
  Bits b;
  b.bits(subset ? 83 : 66, 8);  // scalable baseline / baseline
  b.bits(0, 8);                 // constraint flags
  b.bits(30, 8);
  b.ue(subset ? 1 : 0);
  if (subset) {
    b.ue(1);  // chroma_format_idc
    b.ue(0);  // bit_depth_luma_minus8
    b.ue(0);  // bit_depth_chroma_minus8
    b.bit(0);
    b.bit(0); // seq_scaling_matrix_present_flag
  }
  b.ue(0);    // log2_max_frame_num_minus4
  b.ue(0);    // pic_order_cnt_type
  b.ue(0);    // log2_max_pic_order_cnt_lsb_minus4
  b.ue(2);    // max_num_ref_frames
  b.bit(0);   // gaps_in_frame_num_value_allowed_flag
  b.ue(1);    // pic_width_in_mbs_minus1
  b.ue(1);    // pic_height_in_map_units_minus1
  b.bit(1);   // frame_mbs_only_flag
  b.bit(1);   // direct_8x8_inference_flag
  b.bit(0);   // frame_cropping_flag
  b.bit(0);   // vui_parameters_present_flag
  if (subset) {
    b.bit(0);     // inter_layer_deblocking_filter_control_present_flag
    b.bits(0, 2); // extended_spatial_scalability_idc
    b.bit(0);     // chroma_phase_x_plus1_flag
    b.bits(0, 2); // chroma_phase_y_plus1
    b.bit(0);     // seq_tcoeff_level_prediction_flag
    b.bit(0);     // slice_header_restriction_flag
    b.bit(0);     // svc_vui_parameters_present_flag
    b.bit(0);     // additional_extension2_flag
  }
  b.finish();
  return b;
}

Bits makePps(bool cabac) {
  Bits b;
  b.ue(cabac ? 1 : 0);
  b.ue(cabac ? 1 : 0);
  b.bit(cabac);
  b.bit(0);
  b.ue(0);    // num_slice_groups_minus1
  b.ue(0);    // num_ref_idx_l0_default_active_minus1
  b.ue(0);    // num_ref_idx_l1_default_active_minus1
  b.bit(0);   // weighted_pred_flag
  b.bits(0, 2);
  b.se(0);
  b.se(0);
  b.se(0);
  b.bit(1);   // deblocking_filter_control_present_flag
  b.bit(0);
  b.bit(0);
  b.finish();
  return b;
}

std::vector<uint8_t> makeBSlice(const uint8_t *data, size_t size) {
  std::vector<uint8_t> stream;
  appendNal(stream, 0x67, makeSps(false));
  appendNal(stream, 0x6f, makeSps(true));
  appendNal(stream, 0x68, makePps(false));
  appendNal(stream, 0x68, makePps(true));

  // A complete, small base-layer IDR picture supplies picture state before
  // presenting the enhancement-layer B slice.
  Bits base;
  base.ue(0);       // first_mb_in_slice
  base.ue(2);       // I slice
  base.ue(0);       // base PPS
  base.bits(0, 4);  // frame_num
  base.ue(0);       // idr_pic_id
  base.bits(0, 4);  // pic_order_cnt_lsb
  base.bit(0);      // no_output_of_prior_pics_flag
  base.bit(0);      // long_term_reference_flag
  base.se(0);       // slice_qp_delta
  base.ue(1);       // disable_deblocking_filter_idc
  for (unsigned mb = 0; mb < 4; ++mb) {
    base.ue(25);    // I_PCM
    base.align();
    for (unsigned sample = 0; sample < 384; ++sample)
      base.bits(size ? data[(sample + mb) % size] : 0x80, 8);
  }
  base.finish();
  appendNal(stream, 0x65, base);

  Bits enh;
  enh.ue(0);       // first_mb_in_slice
  enh.ue(1);       // B slice, rather than the observed P-slice setup
  enh.ue(1);       // CABAC enhancement PPS
  enh.bits(1, 4);  // frame_num
  enh.bits(1, 4);  // pic_order_cnt_lsb
  enh.bit(1);      // direct_spatial_mv_pred_flag
  enh.bit(1);      // num_ref_idx_active_override_flag
  // Preserve the entire fuzzed ranges, including values the parser rejects.
  enh.ue(size > 2 ? data[2] : 0);  // num_ref_idx_l0_active_minus1
  enh.ue(size > 3 ? data[3] : 0);  // num_ref_idx_l1_active_minus1
  enh.bit(0);      // ref_pic_list_reordering_flag_l0
  enh.bit(0);      // ref_pic_list_reordering_flag_l1
  enh.ue(0);       // cabac_init_idc
  enh.se(size > 4 ? static_cast<int8_t>(data[4]) : 0);
  enh.ue(1);       // disable_deblocking_filter_idc
  enh.bit(1);      // cabac_alignment_one_bit
  enh.align();
  // The remaining bytes are the CABAC macroblock/reference/motion syntax.
  // Escape them as RBSP, without translating or restricting their values.
  for (size_t i = 5; i < size; ++i) enh.bits(data[i], 8);
  enh.finish();
  appendNal(stream, 0x14, enh, true);
  return stream;
}

class Decoder {
 public:
  Decoder() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
    handle_ = op.s_ivd_create_op_t.pv_handle;
    if (!handle_) return;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    handle_->u4_size = sizeof(iv_obj_t);

    // Retained for the lifetime of the decoder; no decode can outlive them.
    planes_[0].resize(2048u * 2048u);
    planes_[1].resize(1024u * 1024u);
    planes_[2].resize(1024u * 1024u);
    setFrameMode();
  }

  bool ready() const { return handle_ != nullptr; }

  void reset() {
    if (!handle_) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
    setFrameMode();
  }

  void decode(const uint8_t *data, size_t size, bool direct) {
    if (!handle_ || size <= 16 || size > UINT32_MAX) return;
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &in = ip.s_ivd_video_decode_ip_t;
    auto &out = op.s_ivd_video_decode_op_t;
    in.u4_size = sizeof(ip);
    in.e_cmd = IVD_CMD_VIDEO_DECODE;
    in.u4_ts = 0;
    in.pv_stream_buffer = const_cast<uint8_t *>(data);
    in.u4_num_Bytes = static_cast<UWORD32>(size);
    in.s_out_buffer.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      in.s_out_buffer.pu1_bufs[i] = planes_[i].data();
      in.s_out_buffer.u4_min_out_buf_size[i] =
          static_cast<UWORD32>(planes_[i].size());
    }

    // The SVC decoder clears sizeof(isvcd_video_decode_op_t), not merely
    // sizeof(ivd_video_decode_op_t). Both API paths require this full object.
    out.u4_size = sizeof(op);
    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    if ((out.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      out.u4_size = sizeof(op);
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    }
  }

 private:
  void setFrameMode() {
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.e_vid_dec_mode = IVD_DECODE_FRAME;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.u4_disp_wd = 2048;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  iv_obj_t *handle_ = nullptr;
  std::vector<uint8_t> planes_[3];
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size < 17 || size > (1u << 20)) return 0;
  static Decoder *decoder = new Decoder();
  if (!decoder->ready()) return 0;

  // Exercise the CABAC enhancement-layer B-slice route before replaying the
  // seed's unmodified bytes. The direct call uses the full SVC output object.
  std::vector<uint8_t> variant = makeBSlice(data, size);
  decoder->reset();
  decoder->decode(variant.data(), variant.size(), true);

  decoder->reset();
  decoder->decode(data, size, false);
  return 0;
}