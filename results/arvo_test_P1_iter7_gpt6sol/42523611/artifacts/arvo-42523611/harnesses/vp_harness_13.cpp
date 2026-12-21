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

/* Declared in the supplied decoder source; the public API remains the
 * primary decode path. A direct call supplies the SVC-sized API structures. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  if (size <= 0) return nullptr;
  size_t a = std::max<size_t>(alignment, sizeof(void *));
  if (a & (a - 1)) return nullptr;
  void *p = nullptr;
  return posix_memalign(&p, a, static_cast<size_t>(size)) == 0 ? p : nullptr;
}

void iv_aligned_free(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
    memset(&out_, 0, sizeof(out_));
  }

  bool create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return allocateOutput(64, 64);
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    /* ivd_ctl_set_config_ip_t: size, command, subcommand, display width,
       skip mode, output mode, decode mode. */
    UWORD32 ip[7] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_SETPARAMS, 0, 0, 0,
                     static_cast<UWORD32>(mode)};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setArchitecture(IVD_ARCH_T arch) {
    if (!handle_) return;
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  size_t decode(const uint8_t *data, size_t size, bool direct) {
    if (!handle_ || size <= 16 || size > UINT32_MAX) return 0;

    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ivd_video_decode_ip_t &base_ip = ip.s_ivd_video_decode_ip_t;
    ivd_video_decode_op_t &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer = out_;
    base_op.u4_size = sizeof(op);

    auto call = [&]() {
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    };
    call();

    /* Preserve the reference decodeFrame retry on a resolution change. */
    if ((base_op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      base_op.u4_size = sizeof(op);
      call();
    }

    size_t consumed = base_op.u4_num_bytes_consumed;
    if (base_op.u4_pic_wd && base_op.u4_pic_ht &&
        (base_op.u4_pic_wd != width_ || base_op.u4_pic_ht != height_)) {
      allocateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);
    }
    return consumed ? consumed : 4;
  }

 private:
  bool allocateOutput(UWORD32 width, UWORD32 height) {
    if (!width || !height || width > 10240 || height > 10240 ||
        static_cast<size_t>(width) * height > 4 * 1024 * 1024)
      return false;

    /* Keep previous output storage alive across calls that may still refer
       to it. The decoder is reset before the next fuzz input. */
    const size_t bytes = static_cast<size_t>(width) * height * 2 + 4096;
    for (size_t i = 0; i != 3; ++i) {
      storage_.emplace_back(new uint8_t[bytes]());
      out_.pu1_bufs[i] = storage_.back().get();
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
    out_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
    return true;
  }

  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  UWORD32 width_ = 0, height_ = 0;
  std::vector<std::unique_ptr<uint8_t[]>> storage_;
};

class Bits {
 public:
  void bit(unsigned v) {
    if (!(count_ & 7)) bytes_.push_back(0);
    bytes_.back() |= (v & 1) << (7 - (count_ & 7));
    ++count_;
  }
  void bits(unsigned v, unsigned n) {
    while (n) bit((v >> --n) & 1);
  }
  void ue(unsigned v) {
    uint64_t x = static_cast<uint64_t>(v) + 1;
    unsigned n = 0;
    for (uint64_t t = x; t > 1; t >>= 1) ++n;
    for (unsigned i = 0; i < n; ++i) bit(0);
    for (int i = static_cast<int>(n); i >= 0; --i)
      bit(static_cast<unsigned>((x >> i) & 1));
  }
  void se(int v) { ue(v <= 0 ? static_cast<unsigned>(-2LL * v)
                            : static_cast<unsigned>(2LL * v - 1)); }
  void trailing() {
    bit(1);
    while (count_ & 7) bit(0);
  }
  void align() {
    while (count_ & 7) bit(1);
  }
  void byte(uint8_t v) { bits(v, 8); }
  const std::vector<uint8_t> &bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  size_t count_ = 0;
};

void nal(std::vector<uint8_t> &dst, uint8_t header,
         const std::vector<uint8_t> &rbsp,
         const std::vector<uint8_t> &extension = {}) {
  dst.insert(dst.end(), {0, 0, 1, header});
  dst.insert(dst.end(), extension.begin(), extension.end());
  unsigned zeros = 0;
  for (uint8_t b : rbsp) {
    if (zeros >= 2 && b <= 3) {
      dst.push_back(3);
      zeros = 0;
    }
    dst.push_back(b);
    zeros = b == 0 ? zeros + 1 : 0;
  }
}

std::vector<uint8_t> sps(bool subset) {
  Bits b;
  b.bits(subset ? 83 : 66, 8);
  b.bits(0, 8);
  b.bits(30, 8);
  b.ue(0);             // seq_parameter_set_id
  b.ue(0);             // log2_max_frame_num_minus4
  b.ue(0);             // pic_order_cnt_type
  b.ue(0);             // log2_max_pic_order_cnt_lsb_minus4
  b.ue(2);             // max_num_ref_frames
  b.bit(1);            // gaps_in_frame_num_value_allowed_flag
  b.ue(0);             // one macroblock wide
  b.ue(0);             // one macroblock high
  b.bit(1);            // frame_mbs_only_flag
  b.bit(1);            // direct_8x8_inference_flag
  b.bit(0);            // frame_cropping_flag
  b.bit(0);            // vui_parameters_present_flag
  if (subset) {
    b.bit(0);          // inter_layer_deblocking_filter_control_present_flag
    b.bits(0, 2);      // extended_spatial_scalability_idc
    b.bit(0);          // seq_tcoeff_level_prediction_flag
    b.bit(0);          // slice_header_restriction_flag
    b.bit(0);          // svc_vui_parameters_present_flag
    b.bit(0);          // additional_extension2_flag
  }
  b.trailing();
  return b.bytes();
}

std::vector<uint8_t> pps() {
  Bits b;
  b.ue(0); b.ue(0);
  b.bit(1);            // CABAC
  b.bit(0);            // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);             // num_slice_groups_minus1
  b.ue(0); b.ue(0);    // default L0 and L1 reference counts
  b.bit(0); b.bits(0, 2);
  b.se(0); b.se(0); b.se(0);
  b.bit(1); b.bit(0); b.bit(0);
  b.trailing();
  return b.bytes();
}

std::vector<uint8_t> svcExtension(bool idr, uint8_t priority) {
  Bits b;
  b.bit(1);            // svc_extension_flag
  b.bit(idr);
  b.bits(priority & 63, 6);
  b.bit(1);            // no_inter_layer_pred_flag
  b.bits(1, 3);        // enhancement dependency_id
  b.bits(0, 4);        // quality_id
  b.bits(0, 3);        // temporal_id
  b.bit(0);            // use_ref_base_pic_flag
  b.bit(0);            // discardable_flag
  b.bit(1);            // output_flag
  b.bits(3, 2);        // reserved_three_2bits
  return b.bytes();
}

std::vector<uint8_t> pcmPicture(const uint8_t *data, size_t size,
                                bool extension) {
  Bits b;
  b.ue(0); b.ue(2); b.ue(0); // first MB, I slice, PPS
  b.bits(0, 4);              // frame_num
  b.ue(0);                   // idr_pic_id
  b.bits(0, 4);              // pic_order_cnt_lsb
  b.bit(0); b.bit(0);        // IDR reference marking
  if (extension) b.bit(0);   // store_ref_base_pic_flag
  b.se(0);                   // slice_qp_delta
  b.ue(1);                   // disable_deblocking_filter_idc
  b.ue(25);                  // I_PCM macroblock
  b.align();
  for (size_t i = 0; i < 384; ++i)
    b.byte(size ? data[(i + 10) % size] : 0);
  b.trailing();
  return b.bytes();
}

std::vector<uint8_t> bPicture(const uint8_t *data, size_t size) {
  auto at = [&](size_t i) -> uint8_t { return i < size ? data[i] : 0; };
  Bits b;
  b.ue(0); b.ue(1); b.ue(0); // first MB, B slice, PPS
  b.bits(1, 4);              // frame_num
  b.bits(1, 4);              // pic_order_cnt_lsb
  b.bit(at(2) & 1);          // direct_spatial_mv_pred_flag
  b.bit(1);                  // num_ref_idx_active_override_flag
  b.ue(at(0));               // full fuzz-controlled L0 count
  b.ue(at(1));               // full fuzz-controlled L1 count
  b.bit(0); b.bit(0);        // reference-list reordering flags
  b.bit(0);                  // adaptive_ref_pic_marking_mode_flag
  b.ue(at(3));               // cabac_init_idc
  b.se(static_cast<int8_t>(at(4))); // slice_qp_delta
  b.ue(at(5));               // deblocking_filter_idc
  b.align();                 // CABAC alignment
  const size_t n = std::min<size_t>(size, 2048);
  for (size_t i = 0; i < n; ++i) b.byte(data[i]);
  for (unsigned i = 0; i < 16; ++i) b.byte(0xff);
  return b.bytes();
}

void runStream(Codec &codec, const uint8_t *data, size_t size,
               unsigned limit, bool directFirst) {
  size_t offset = 0;
  for (unsigned i = 0; i < limit && offset < size; ++i) {
    size_t consumed =
        codec.decode(data + offset, size - offset, directFirst && i == 0);
    offset += std::min(consumed, size - offset);
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size < 17) return 0;

  /* The seed's option bytes are inspected without removing them from the
     stream: every anchored decode still receives the original data and size. */
  static Codec codec(kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))]);
  static bool initialized = codec.create();
  static bool first = true;
  if (!initialized) return 0;
  if (!first) codec.reset();
  first = false;

  codec.setArchitecture(
      kArchitectures[data[8] % (sizeof(kArchitectures) /
                                sizeof(kArchitectures[0]))]);

  codec.setMode(IVD_DECODE_HEADER);
  codec.decode(data, size, true);
  codec.setMode(IVD_DECODE_FRAME);

  /* Direct SVC decode is an additional entry route before the ordinary API
     path. Both receive the PoC buffer unchanged. */
  runStream(codec, data, size, 100, true);

  /* Construct a separate CABAC enhancement-layer B-slice experiment. An
     enhancement reference picture is decoded before reset; after reset the
     B slice varies both reference counts and the CABAC/motion payload. */
  std::vector<uint8_t> setup;
  nal(setup, 0x67, sps(false));
  nal(setup, 0x6f, sps(true));
  nal(setup, 0x68, pps());
  nal(setup, 0x65, pcmPicture(data, size, false));
  nal(setup, 0x74, pcmPicture(data, size, true),
      svcExtension(true, data[6]));

  codec.reset();
  codec.setMode(IVD_DECODE_HEADER);
  codec.decode(setup.data(), setup.size(), false);
  codec.setMode(IVD_DECODE_FRAME);
  runStream(codec, setup.data(), setup.size(), 16, false);

  codec.reset();
  std::vector<uint8_t> variant;
  nal(variant, 0x67, sps(false));
  nal(variant, 0x6f, sps(true));
  nal(variant, 0x68, pps());
  nal(variant, 0x74, bPicture(data, size),
      svcExtension(false, data[7]));
  codec.setMode(IVD_DECODE_HEADER);
  codec.decode(variant.data(), variant.size(), false);
  codec.setMode(IVD_DECODE_FRAME);
  runStream(codec, variant.data(), variant.size(), 16, false);
  return 0;
}