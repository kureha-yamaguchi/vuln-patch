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

#define ivd_api_function isvcd_api_function

/* ------------------------------------------------------------------ */
/* Aligned alloc/free handed to the decoder (same as reference)        */
/* ------------------------------------------------------------------ */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
  void *buf = NULL;
  (void)ctxt;
  if (0 != posix_memalign(&buf, alignment, size)) return NULL;
  return buf;
}
static void iv_aligned_free(void *ctxt, void *buf) {
  (void)ctxt;
  free(buf);
}

/* ------------------------------------------------------------------ */
/* Offsets into the fuzz input for config fields                       */
/* ------------------------------------------------------------------ */
enum {
  OFFSET_COLOR_FORMAT = 6,
  OFFSET_NUM_CORES,
  OFFSET_ARCH,
  OFFSET_RESET_CTRL,
  OFFSET_MAX,
};

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};
static const IVD_ARCH_T kArchs[] = {
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42, ARCH_ARM_NONEON};

static const int kMaxDecodeCalls = 64;

/* ------------------------------------------------------------------ */
/* Minimal codec wrapper around the SVC public API                     */
/* ------------------------------------------------------------------ */
class Codec {
 public:
  Codec(IV_COLOR_FORMAT_T color, size_t cores)
      : mColor(color), mCores(cores), mCodec(nullptr), mW(0), mH(0) {
    memset(&mOutBuf, 0, sizeof(mOutBuf));
  }
  ~Codec() { destroy(); }

  bool create() {
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = mColor;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(nullptr, &create_ip, &create_op);
    if (ret != IV_SUCCESS) return false;
    mCodec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (!mCodec) return false;
    mCodec->pv_fxns = (void *)&ivd_api_function;
    mCodec->u4_size = sizeof(iv_obj_t);
    return true;
  }

  void destroy() {
    if (!mCodec) return;
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(mCodec, &del_ip, &del_op);
    mCodec = nullptr;
    freeFrame();
  }

  void setCores() {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = (UWORD32)mCores;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(mCodec, &ip, &op);
  }

  void setArch(IVD_ARCH_T arch) {
    isvcd_ctl_set_processor_ip_t ip{};
    isvcd_ctl_set_processor_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(mCodec, &ip, &op);
  }

  void setDecodeMode(IVD_VIDEO_DECODE_MODE_T mode) {
    ih264d_ctl_set_config_ip_t ip{};
    ih264d_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ip);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(op);
    ivd_api_function(mCodec, &ip, &op);
  }

  /* The new route: issue IVD_CMD_VIDEO_CTL reset between decode calls.
     This frees the dynamic buffers (isvcd_reset -> isvcd_init_decoder ->
     isvcd_free_dynamic_bufs) while downstream state may still point into
     them, which is the root cause under analysis. */
  void reset() {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(mCodec, &ip, &op);
  }

  void allocFrame() {
    freeFrame();
    UWORD32 w = mW ? mW : 1920;
    UWORD32 h = mH ? mH : 1088;

    size_t sizes[4] = {0};
    UWORD32 num = 0;
    switch (mColor) {
      case IV_YUV_420P:
        sizes[0] = (size_t)w * h;
        sizes[1] = (size_t)(w / 2) * (h / 2);
        sizes[2] = (size_t)(w / 2) * (h / 2);
        num = 3;
        break;
      case IV_YUV_420SP_UV:
      case IV_YUV_420SP_VU:
        sizes[0] = (size_t)w * h;
        sizes[1] = (size_t)w * (h / 2);
        num = 2;
        break;
      default:
        sizes[0] = (size_t)w * h * 2;
        num = 1;
        break;
    }
    mOutBuf.u4_num_bufs = num;
    for (UWORD32 i = 0; i < num; i++) {
      mOutBuf.u4_min_out_buf_size[i] = sizes[i] ? sizes[i] : 1;
      mOutBuf.pu1_bufs[i] = (UWORD8 *)malloc(mOutBuf.u4_min_out_buf_size[i]);
    }
  }

  void freeFrame() {
    for (UWORD32 i = 0; i < IVD_VIDDEC_MAX_IO_BUFFERS; i++) {
      if (mOutBuf.pu1_bufs[i]) {
        free(mOutBuf.pu1_bufs[i]);
        mOutBuf.pu1_bufs[i] = nullptr;
      }
    }
    memset(&mOutBuf, 0, sizeof(mOutBuf));
  }

  IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                   size_t *consumed) {
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBuf;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret = ivd_api_function(mCodec, &dec_ip, &dec_op);

    if (IVD_RES_CHANGED ==
        (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
      reset();
      ret = ivd_api_function(mCodec, &dec_ip, &dec_op);
    }

    *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*consumed) *consumed = 4;

    UWORD32 pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
    UWORD32 ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
    if (pw && ph && (mW != pw || mH != ph)) {
      mW = std::min(pw, (UWORD32)4096);
      mH = std::min(ph, (UWORD32)4096);
      allocFrame();
    }
    return ret;
  }

 private:
  IV_COLOR_FORMAT_T mColor;
  size_t mCores;
  iv_obj_t *mCodec;
  ivd_out_bufdesc_t mOutBuf;
  UWORD32 mW, mH;
};

/* ------------------------------------------------------------------ */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < OFFSET_MAX) return 0;

  IV_COLOR_FORMAT_T color =
      kColorFormats[data[OFFSET_COLOR_FORMAT] %
                    (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
  size_t cores = (data[OFFSET_NUM_CORES] % 4) + 1;
  IVD_ARCH_T arch =
      kArchs[data[OFFSET_ARCH] % (sizeof(kArchs) / sizeof(kArchs[0]))];

  /* Controls the new route: how often we force an explicit reset between
     decode calls (root cause: reset frees dynamic buffers while downstream
     state still references them). Give the fuzzer the whole range. */
  uint8_t reset_ctrl = data[OFFSET_RESET_CTRL];

  Codec codec(color, cores);
  if (!codec.create()) return 0;

  codec.setArch(arch);
  codec.setCores();
  codec.setDecodeMode(IVD_DECODE_FRAME);
  codec.allocFrame();

  const uint8_t *p = data;
  size_t remaining = size;
  int call = 0;

  while (remaining > 0 && call < kMaxDecodeCalls) {
    size_t consumed = 0;
    codec.decodeFrame(p, remaining, &consumed);

    if (consumed > remaining) consumed = remaining;
    if (consumed == 0) consumed = 1;
    p += consumed;
    remaining -= consumed;

    /* Interleave explicit resets with decode, driven by fuzz byte:
       a reset frees the dynamic/pred/ref buffers; the next decode of the
       same stream may reuse state pointing at the freed allocations. */
    if (reset_ctrl && ((call % ((reset_ctrl & 0x7) + 1)) == 0)) {
      codec.reset();
      /* Re-feed the remaining bytes right after the reset to maximise the
         chance that stale per-picture state meets reallocated buffers. */
      if (remaining > 0) {
        size_t c2 = 0;
        codec.decodeFrame(p, remaining, &c2);
        if (c2 > remaining) c2 = remaining;
        if (c2 == 0) c2 = 1;
        p += c2;
        remaining -= c2;
      }
    }

    call++;
  }

  return 0;
}