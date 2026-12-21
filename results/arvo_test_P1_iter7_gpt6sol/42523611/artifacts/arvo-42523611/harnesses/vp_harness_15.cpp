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

/* This function is defined in the SVC decoder but is not declared by isvcd.h. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void iv_aligned_free(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565,     IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q,    ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
    memset(&out_, 0, sizeof(out_));
  }

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[2] = {sizeof(op), 0};
      isvcd_api_function(handle_, ip, op);
    }
    for (void *p : allocations_) free(p);
  }

  bool create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.pf_aligned_alloc = iv_aligned_malloc;
    ip.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
      return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->u4_size = sizeof(iv_obj_t);
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return true;
  }

  void setArchitecture(IVD_ARCH_T arch) {
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    UWORD32 ip[7] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_SETPARAMS,
                     static_cast<UWORD32>(mode), 0, 0, 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  /*
   * Both entry points require the SVC-sized output object: the implementation
   * clears the entire isvcd_video_decode_op_t, not merely its IVD prefix.
   */
  isvcd_video_decode_op_t decode(const uint8_t *data, size_t size,
                                  bool direct) {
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

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);
    return op;
  }

  void allocateFrame(UWORD32 width, UWORD32 height) {
    width = std::min(width, static_cast<UWORD32>(10240));
    height = std::min(height, static_cast<UWORD32>(10240));
    if (!width || !height) return;

    const size_t bytes = static_cast<size_t>(width) * height * 4;
    UWORD8 *planes[3] = {};
    for (unsigned i = 0; i < 3; ++i) {
      planes[i] = static_cast<UWORD8 *>(malloc(bytes));
      if (!planes[i]) {
        for (unsigned j = 0; j < i; ++j) free(planes[j]);
        return;
      }
    }

    /* Retain older output buffers until the decoder handle is deleted. */
    for (UWORD8 *p : planes) allocations_[allocation_count_++] = p;
    out_.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      out_.pu1_bufs[i] = planes[i];
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
    width_ = width;
    height_ = height;
  }

  void decodeHeader(const uint8_t *data, size_t size, bool direct) {
    setMode(IVD_DECODE_HEADER);
    const auto op = decode(data, size, direct);
    const auto &base = op.s_ivd_video_decode_op_t;
    if (base.u4_pic_wd && base.u4_pic_ht)
      allocateFrame(base.u4_pic_wd, base.u4_pic_ht);
    if (!out_.u4_num_bufs) allocateFrame(640, 480);
    setMode(IVD_DECODE_FRAME);
  }

  size_t decodeFrame(const uint8_t *data, size_t size, bool direct) {
    auto op = decode(data, size, direct);
    auto &base = op.s_ivd_video_decode_op_t;
    if (IVD_RES_CHANGED == (base.u4_error_code & 0xff)) {
      reset();
      op = decode(data, size, direct);
      base = op.s_ivd_video_decode_op_t;
    }
    if (base.u4_pic_wd && base.u4_pic_ht &&
        (base.u4_pic_wd != width_ || base.u4_pic_ht != height_))
      allocateFrame(base.u4_pic_wd, base.u4_pic_ht);
    return base.u4_num_bytes_consumed ? base.u4_num_bytes_consumed : 4;
  }

 private:
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
  void *allocations_[96] = {};
  unsigned allocation_count_ = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= 10 || size > UINT32_MAX) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const IVD_ARCH_T arch =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  /*
   * Exercise the decoder's other entry point with the unmodified seed before
   * the reference-style frame path. A separate handle keeps this probe from
   * changing the state or byte mapping of that path.
   */
  {
    Codec probe(format);
    if (probe.create()) {
      probe.setArchitecture(arch);
      probe.decodeHeader(data, size, true);
      probe.reset();
      probe.decodeHeader(data, size, true);
      probe.decodeFrame(data, size, true);
    }
  }

  Codec codec(format);
  if (!codec.create()) return 0;
  codec.setArchitecture(arch);
  codec.decodeHeader(data, size, false);

  /* The first frame call receives precisely the original (data, size). */
  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < size; ++calls) {
    size_t consumed = codec.decodeFrame(data + offset, size - offset, false);
    offset += std::min(consumed, size - offset);
  }
  return 0;
}