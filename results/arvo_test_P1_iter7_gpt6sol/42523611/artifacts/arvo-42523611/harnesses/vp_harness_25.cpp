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

/* This decoder entry point is defined in decoder/svc/isvcd_api.c. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

constexpr IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

constexpr IVD_ARCH_T kArchitectures[] = {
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
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_) handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    }
  }

  ~Decoder() {
    if (!handle_) return;
    UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool valid() const { return handle_ != nullptr; }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    /* ivd_ctl_set_config_ip_t: size, command, subcommand, and three modes. */
    UWORD32 ip[6] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_SETPARAMS, static_cast<UWORD32>(mode), 0, 0};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setArchitecture(IVD_ARCH_T arch) {
    if (!handle_) return;
    UWORD32 ip[5] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[3] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void allocateOutput(UWORD32 width, UWORD32 height) {
    width = std::min(width ? width : UWORD32{1920}, UWORD32{4096});
    height = std::min(height ? height : UWORD32{1080}, UWORD32{4096});
    const size_t pixels = static_cast<size_t>(width) * height;
    const size_t capacity = pixels * 4;
    if (capacity <= capacity_) return;

    for (auto &plane : planes_) {
      plane.reset(new uint8_t[capacity]);
    }
    capacity_ = capacity;
  }

  /*
   * Both call paths use the SVC-sized output object. isvcd_video_decode
   * clears sizeof(isvcd_video_decode_op_t), not sizeof(ivd_video_decode_op_t).
   */
  UWORD32 decode(const uint8_t *data, size_t size, size_t *consumed,
                 bool direct) {
    *consumed = 0;
    if (!handle_ || size > UINT32_MAX) return 0;

    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &base_ip = ip.s_ivd_video_decode_ip_t;
    auto &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);

    base_ip.s_out_buffer.u4_num_bufs =
        format_ == IV_YUV_420P
            ? 3
            : (format_ == IV_YUV_420SP_UV || format_ == IV_YUV_420SP_VU)
                  ? 2
                  : 1;
    for (UWORD32 i = 0; i < base_ip.s_out_buffer.u4_num_bufs; ++i) {
      base_ip.s_out_buffer.pu1_bufs[i] = planes_[i].get();
      base_ip.s_out_buffer.u4_min_out_buf_size[i] =
          static_cast<UWORD32>(capacity_);
    }
    base_op.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    if ((base_op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      base_op.u4_size = sizeof(op);
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    }

    *consumed = base_op.u4_num_bytes_consumed;
    if (!*consumed) *consumed = 4;

    if (base_op.u4_pic_wd && base_op.u4_pic_ht)
      allocateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);
    return base_op.u4_error_code;
  }

 private:
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  std::unique_ptr<uint8_t[]> planes_[3];
  size_t capacity_ = 0;
};

void Feed(Decoder &decoder, const uint8_t *data, size_t size, bool direct) {
  decoder.setMode(IVD_DECODE_HEADER);
  size_t consumed = 0;
  decoder.decode(data, size, &consumed, direct);
  decoder.allocateOutput(1920, 1080);
  decoder.setMode(IVD_DECODE_FRAME);

  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < size; ++calls) {
    decoder.decode(data + offset, size - offset, &consumed, direct);
    offset += std::min(consumed, size - offset);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Preserve the reference harness's option offsets and pass the entire
   * original byte sequence, without removing those option bytes, to decode.
   */
  if (size < 10 || size > UINT32_MAX) return 0;
  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const IVD_ARCH_T arch =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  /* A separate decoder makes the direct SVC decode entry point do work
   * before the reference-style API path encounters the recorded crash.
   */
  {
    Decoder direct(format);
    if (direct.valid()) {
      direct.setArchitecture(arch);
      direct.allocateOutput(1920, 1080);
      Feed(direct, data, size, true);
    }
  }

  Decoder anchored(format);
  if (!anchored.valid()) return 0;
  anchored.setArchitecture(arch);
  anchored.allocateOutput(1920, 1080);
  Feed(anchored, data, size, false);

  /* On builds where the anchored failure is fixed, exercise the lifetime
   * transition again with the same, unmodified bitstream.
   */
  anchored.reset();
  Feed(anchored, data, size, false);
  return 0;
}