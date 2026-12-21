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
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

enum {
  OFFSET_COLOR_FORMAT = 6,
  OFFSET_NUM_CORES,
  OFFSET_ARCH,
  OFFSET_TGT_LAYER,
  OFFSET_MAX
};

class Codec {
 public:
  Codec(IV_COLOR_FORMAT_T format, UWORD32 cores, IVD_ARCH_T architecture,
        UWORD32 target_layer)
      : format_(format),
        cores_(cores),
        architecture_(architecture),
        target_layer_(target_layer) {
    memset(&out_, 0, sizeof(out_));
  }

  ~Codec() { destroy(); }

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

    // These controls precede parsing, as in the decoder's normal fuzz setup.
    UWORD32 cores_ip[4] = {sizeof(cores_ip), IVD_CMD_VIDEO_CTL,
                            IH264D_CMD_CTL_SET_NUM_CORES, cores_};
    UWORD32 cores_op[2] = {sizeof(cores_op), 0};
    isvcd_api_function(handle_, cores_ip, cores_op);

    UWORD32 arch_ip[5] = {
        sizeof(arch_ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
        static_cast<UWORD32>(architecture_), 0};
    UWORD32 arch_op[2] = {sizeof(arch_op), 0};
    isvcd_api_function(handle_, arch_ip, arch_op);

    // SVC target-layer control: four one-byte layer identifiers follow the
    // three-word control header. A failed control leaves the decoder usable.
    UWORD32 layer_ip[4] = {sizeof(layer_ip), IVD_CMD_VIDEO_CTL, 0x100,
                            target_layer_};
    UWORD32 layer_op[2] = {sizeof(layer_op), 0};
    isvcd_api_function(handle_, layer_ip, layer_op);
    return true;
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    UWORD32 ip[8] = {};
    UWORD32 op[2] = {sizeof(op), 0};
    ip[0] = sizeof(ivd_ctl_set_config_ip_t);
    ip[1] = IVD_CMD_VIDEO_CTL;
    ip[2] = IVD_CMD_CTL_SETPARAMS;
    ip[3] = static_cast<UWORD32>(mode);
    if (handle_) isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    if (handle_) isvcd_api_function(handle_, ip, op);
  }

  void decodeHeader(const uint8_t *data, size_t size) {
    setMode(IVD_DECODE_HEADER);
    isvcd_video_decode_op_t op{};
    decode(data, size, false, &op);
    updateOutput(op.s_ivd_video_decode_op_t);
    setMode(IVD_DECODE_FRAME);
  }

  size_t decodeFrame(const uint8_t *data, size_t size, bool direct) {
    isvcd_video_decode_op_t op{};
    decode(data, size, direct, &op);

    ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
    if ((result.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      decode(data, size, direct, &op);
    }

    size_t consumed = op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!consumed) consumed = 4;
    updateOutput(op.s_ivd_video_decode_op_t);
    return consumed;
  }

 private:
  void decode(const uint8_t *data, size_t size, bool direct,
              isvcd_video_decode_op_t *op) {
    if (!handle_) return;
    isvcd_video_decode_ip_t ip{};
    ip.s_ivd_video_decode_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
        const_cast<uint8_t *>(data);
    ip.s_ivd_video_decode_ip_t.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_ivd_video_decode_ip_t.s_out_buffer = out_;
    op->s_ivd_video_decode_op_t.u4_size = sizeof(*op);

    if (direct)
      isvcd_video_decode(handle_, &ip, op);
    else
      isvcd_api_function(handle_, &ip, op);
  }

  void updateOutput(const ivd_video_decode_op_t &op) {
    const UWORD32 width = op.u4_pic_wd;
    const UWORD32 height = op.u4_pic_ht;
    if (!width || !height || (width == width_ && height == height_))
      return;

    // Keep output storage alive until the decoder handle has been deleted.
    if (width > 2048 || height > 2048) return;
    const size_t plane_size = static_cast<size_t>(width) * height * 2;
    if (!plane_size) return;

    std::unique_ptr<uint8_t[]> replacement[3];
    for (auto &plane : replacement) {
      plane.reset(new uint8_t[plane_size]());
    }
    for (unsigned i = 0; i < 3; ++i) {
      buffers_[i] = std::move(replacement[i]);
      out_.pu1_bufs[i] = buffers_[i].get();
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(plane_size);
    }
    out_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
  }

  void destroy() {
    if (!handle_) return;
    UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
    handle_ = nullptr;
  }

  IV_COLOR_FORMAT_T format_;
  UWORD32 cores_;
  IVD_ARCH_T architecture_;
  UWORD32 target_layer_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_;
  std::unique_ptr<uint8_t[]> buffers_[3];
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < OFFSET_MAX || size > 1U << 20) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[OFFSET_COLOR_FORMAT] %
               (sizeof(kFormats) / sizeof(kFormats[0]))];
  const UWORD32 cores = data[OFFSET_NUM_CORES] % 4 + 1;
  const IVD_ARCH_T architecture =
      kArchitectures[data[OFFSET_ARCH] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
  const UWORD32 target_layer = data[OFFSET_TGT_LAYER] % 2;

  // Exercise the decoder entry point directly on an independent handle
  // before the anchored API path. Both paths receive the original bytes
  // unchanged; the option bytes are not removed from the bitstream.
  {
    Codec exploratory(format, cores, architecture, target_layer);
    if (exploratory.create()) {
      exploratory.decodeHeader(data, size);
      exploratory.decodeFrame(data, size, true);
    }
  }

  Codec anchored(format, cores, architecture, target_layer);
  if (!anchored.create()) return 0;
  anchored.decodeHeader(data, size);

  for (unsigned calls = 0; size && calls < 100; ++calls) {
    const size_t consumed = anchored.decodeFrame(data, size, false);
    const size_t advance = std::min(consumed, size);
    data += advance;
    size -= advance;
  }
  return 0;
}