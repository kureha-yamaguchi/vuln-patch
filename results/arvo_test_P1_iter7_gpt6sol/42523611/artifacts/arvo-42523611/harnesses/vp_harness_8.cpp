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

/* This decoder entry point is also reached through isvcd_api_function. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

class Bits {
 public:
  void Bit(unsigned value) {
    if (used_ == 0) bytes_.push_back(0);
    bytes_.back() |= static_cast<uint8_t>((value & 1) << (7 - used_));
    used_ = (used_ + 1) & 7;
  }

  void N(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void UE(unsigned value) {
    uint64_t code = static_cast<uint64_t>(value) + 1;
    unsigned length = 0;
    for (uint64_t v = code; v != 0; v >>= 1) ++length;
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
    while (used_ != 0) Bit(0);
  }

  const std::vector<uint8_t> &Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned used_ = 0;
};

void StartNal(std::vector<uint8_t> &out, uint8_t header) {
  out.insert(out.end(), {0, 0, 0, 1, header});
}

void AppendEbsp(std::vector<uint8_t> &out, const uint8_t *p, size_t n) {
  unsigned zeros = 0;
  for (size_t i = 0; i < n; ++i) {
    if (zeros == 2 && p[i] <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(p[i]);
    zeros = p[i] == 0 ? zeros + 1 : 0;
  }
}

void AppendBits(std::vector<uint8_t> &out, const Bits &bits) {
  const auto &b = bits.Bytes();
  AppendEbsp(out, b.data(), b.size());
}

void AppendSps(std::vector<uint8_t> &out, bool subset) {
  StartNal(out, subset ? 0x6f : 0x67);
  Bits b;
  b.N(subset ? 86 : 100, 8);  // Scalable High / High profile.
  b.N(0, 8);
  b.N(30, 8);
  b.UE(subset ? 1 : 0);
  b.UE(1);                    // 4:2:0.
  b.UE(0);
  b.UE(0);
  b.Bit(0);
  b.Bit(0);
  b.UE(4);                    // Eight-bit frame_num.
  b.UE(0);                    // POC type 0.
  b.UE(4);                    // Eight-bit POC LSB.
  b.UE(2);
  b.Bit(0);
  b.UE(1);                    // 32 by 32 pixels.
  b.UE(1);
  b.Bit(1);
  b.Bit(1);
  b.Bit(0);
  b.Bit(0);
  if (subset) {
    b.Bit(1);                 // Inter-layer deblocking control present.
    b.N(0, 2);                // No extended spatial scalability.
    b.Bit(0);                 // Chroma phase X.
    b.N(0, 2);                // Chroma phase Y.
    b.Bit(0);                 // No coefficient-level prediction.
    b.Bit(1);                 // Slice-header restriction.
    b.Bit(0);                 // No SVC VUI.
    b.Bit(0);                 // No additional extension.
  }
  b.Trailing();
  AppendBits(out, b);
}

void AppendPps(std::vector<uint8_t> &out, unsigned id) {
  StartNal(out, 0x68);
  Bits b;
  b.UE(id);
  b.UE(id);
  b.Bit(1);                   // CABAC, including in the enhancement layer.
  b.Bit(0);
  b.UE(0);
  b.UE(0);
  b.UE(0);
  b.Bit(0);
  b.N(0, 2);
  b.SE(0);
  b.SE(0);
  b.SE(0);
  b.Bit(1);
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  AppendBits(out, b);
}

size_t StartCode(const uint8_t *data, size_t size, size_t from) {
  for (size_t i = from; i + 3 < size; ++i)
    if (data[i] == 0 && data[i + 1] == 0 &&
        (data[i + 2] == 1 ||
         (data[i + 2] == 0 && data[i + 3] == 1)))
      return i;
  return size;
}

/*
 * Keep SPS/PPS and one base picture supplied by the mutated seed when
 * available. Construct a separate CABAC enhancement B slice rather than
 * changing the bytes passed to the anchored decode.
 */
std::vector<uint8_t> MakeBSliceStream(const uint8_t *data, size_t size) {
  std::vector<uint8_t> out;
  out.reserve(std::min(size, size_t(1 << 20)) + 256);
  AppendSps(out, false);
  AppendSps(out, true);
  AppendPps(out, 0);
  AppendPps(out, 1);

  bool copied_base = false;
  for (size_t at = StartCode(data, size, 0); at < size;) {
    const size_t prefix = data[at + 2] == 1 ? 3 : 4;
    const size_t nal = at + prefix;
    if (nal >= size) break;
    const size_t next = StartCode(data, size, nal + 1);
    const unsigned type = data[nal] & 31;
    if ((type == 7 || type == 8 || type == 15 ||
         ((type == 1 || type == 5) && !copied_base)) &&
        next - at <= 65536) {
      out.insert(out.end(), data + at, data + next);
      if (type == 1 || type == 5) copied_base = true;
    }
    at = next;
  }

  if (!copied_base) {
    StartNal(out, 0x65);
    Bits base;
    base.UE(0);
    base.UE(2);               // Base-layer I picture.
    base.UE(0);
    base.N(0, 8);
    base.UE(0);
    base.N(0, 8);
    base.Bit(0);
    base.Bit(0);
    base.SE(0);
    base.UE(1);
    base.Trailing();
    AppendBits(out, base);
    AppendEbsp(out, data, std::min(size, size_t(4096)));
  }

  StartNal(out, 0x14);        // Non-reference coded slice extension.
  out.insert(out.end(), {0x80, 0x90, 0x07});  // SVC, dependency_id 1.
  Bits b;
  b.UE(0);                    // first_mb_in_slice.
  b.UE(1);                    // B slice, not the PoC's P-slice route.
  b.UE(1);                    // Enhancement-layer CABAC PPS.
  b.N(size > 10 ? data[10] : 1, 8);
  b.N(size > 11 ? data[11] : 1, 8);
  b.Bit(1);                   // direct_spatial_mv_pred_flag.
  b.Bit(1);                   // Reference-count override.
  b.UE(size > 12 ? data[12] : 0);  // Full fuzzed range, list 0.
  b.UE(size > 13 ? data[13] : 0);  // Full fuzzed range, list 1.
  b.Bit(0);                   // No list-0 reordering.
  b.Bit(0);                   // No list-1 reordering.
  b.UE(size > 14 ? data[14] : 0);  // CABAC initialization syntax.
  b.SE(size > 15 ? static_cast<int8_t>(data[15]) : 0);
  b.UE(1);                    // Disable deblocking.
  b.Bit(1);                   // No inter-layer prediction.
  b.Bit(0);                   // Do not skip the slice.
  b.Trailing();
  AppendBits(out, b);

  // Mutations of the seed also vary CABAC MB, reference and motion syntax.
  AppendEbsp(out, data, std::min(size, size_t(1 << 20)));
  out.push_back(0x80);
  return out;
}

class Decoder {
 public:
  Decoder() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (handle_) {
      handle_->u4_size = sizeof(*handle_);
      handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    }

    buffers_.u4_num_bufs = 3;
    buffers_.pu1_bufs[0] = y_;
    buffers_.pu1_bufs[1] = u_;
    buffers_.pu1_bufs[2] = v_;
    buffers_.u4_min_out_buf_size[0] = sizeof(y_);
    buffers_.u4_min_out_buf_size[1] = sizeof(u_);
    buffers_.u4_min_out_buf_size[2] = sizeof(v_);
  }

  bool Ready() const { return handle_ != nullptr; }

  void Reset() {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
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

  void Decode(const uint8_t *data, size_t size, bool direct,
              bool retry_resolution_change) {
    ivd_video_decode_ip_t ip{};
    ivd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = buffers_;
    op.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    if (retry_resolution_change &&
        (op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      Reset();
      op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }
  }

 private:
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t buffers_{};
  static uint8_t y_[2048 * 2048];
  static uint8_t u_[1024 * 1024];
  static uint8_t v_[1024 * 1024];
};

uint8_t Decoder::y_[2048 * 2048];
uint8_t Decoder::u_[1024 * 1024];
uint8_t Decoder::v_[1024 * 1024];

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > (1u << 20)) return 0;

  static Decoder decoder;
  if (!decoder.Ready()) return 0;

  const std::vector<uint8_t> b_stream = MakeBSliceStream(data, size);

  // Exercise the independently constructed enhancement B-slice route first.
  // The direct decode entry point does real header parsing before the API
  // reset/decode sequence; it is not a call placed after the PoC crash.
  decoder.Reset();
  decoder.Mode(IVD_DECODE_HEADER);
  decoder.Decode(b_stream.data(), b_stream.size(), true, false);
  decoder.Mode(IVD_DECODE_FRAME);
  decoder.Reset();
  decoder.Decode(b_stream.data(), b_stream.size(), false, true);

  // Preserve the seed's original bytes-to-decodeFrame mapping: no prefix is
  // removed and no byte of this call's stream is rewritten.
  decoder.Reset();
  decoder.Mode(IVD_DECODE_HEADER);
  decoder.Decode(data, size, false, false);
  decoder.Mode(IVD_DECODE_FRAME);
  decoder.Decode(data, size, false, true);
  return 0;
}