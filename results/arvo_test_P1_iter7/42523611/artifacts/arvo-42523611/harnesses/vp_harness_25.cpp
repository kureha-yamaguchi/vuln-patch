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

namespace {

void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
  void *buf = NULL;
  (void)ctxt;
  if (0 != posix_memalign(&buf, alignment, size)) {
    return NULL;
  }
  return buf;
}

void fuzz_aligned_free(void *ctxt, void *buf) {
  (void)ctxt;
  free(buf);
}

iv_obj_t *createDecoder() {
  isvcd_create_ip_t create_ip;
  isvcd_create_op_t create_op;
  memset(&create_ip, 0, sizeof(create_ip));
  memset(&create_op, 0, sizeof(create_op));

  create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
  create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
  create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
  create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
  create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
  create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
  create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
  create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

  iv_obj_t *codec = NULL;
  IV_API_CALL_STATUS_T ret =
      isvcd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
  if (ret != IV_SUCCESS) {
    return NULL;
  }
  codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
  if (codec) {
    codec->pv_fxns = (void *)&ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);
  }
  return codec;
}

void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
  isvcd_ctl_set_config_ip_t ip;
  isvcd_ctl_set_config_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));

  ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
  ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
  ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
  ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
  op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

  isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

void resetCodec(iv_obj_t *codec) {
  isvcd_ctl_reset_ip_t ip;
  isvcd_ctl_reset_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));

  ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
  ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
  op.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);

  isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

void deleteDecoder(iv_obj_t *codec) {
  isvcd_delete_ip_t ip;
  isvcd_delete_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));
  ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
  ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
  op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
  isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) {
    return 0;
  }

  iv_obj_t *codec = createDecoder();
  if (!codec) {
    return 0;
  }

  /* Configure for frame-decode mode (matches reference harness setup) */
  setParams(codec, IVD_DECODE_FRAME);

  /* Allocate a generous output buffer set */
  ivd_out_bufdesc_t out_buf;
  memset(&out_buf, 0, sizeof(out_buf));
  const UWORD32 kBufSize = 1024 * 1024;
  out_buf.u4_num_bufs = 3;
  for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
    out_buf.u4_min_out_buf_size[i] = kBufSize;
    out_buf.pu1_bufs[i] = (UWORD8 *)malloc(kBufSize);
    if (!out_buf.pu1_bufs[i]) {
      for (UWORD32 j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
      deleteDecoder(codec);
      return 0;
    }
  }

  /* EXPLORATION ROUTE: issue a VIDEO_CTL reset before decoding. This drives
   * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs,
   * exercising the dynamic-buffer free/realloc machinery on the same state the
   * subsequent decode walks, which is the root cause of the use-after-free. */
  resetCodec(codec);

  /* ANCHOR: feed the WHOLE (data, size) buffer to the decode API exactly the
   * way the reference harness's decodeFrame() does — no prefix consumed, no
   * re-encoding — so the recorded PoC remains a valid seed that drives the
   * SVC enhancement-layer parse -> motion-compensation path. Loop so that an
   * in-stream resolution change forces a reset+realloc while decode continues. */
  const uint8_t *cur = data;
  size_t remaining = size;
  int calls = 0;
  const int kMaxCalls = 100;

  while (remaining > 0 && calls < kMaxCalls) {
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = calls;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)cur;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)remaining;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

    /* On resolution change, reset and re-feed the SAME data — this is exactly
     * the sequence that frees dynamic buffers and then re-runs MC over state
     * that may still point into the freed allocations. */
    if (IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
      resetCodec(codec);
      ret = isvcd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
    }
    (void)ret;

    UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (consumed == 0) consumed = 4;
    if (consumed > remaining) consumed = (UWORD32)remaining;
    cur += consumed;
    remaining -= consumed;
    calls++;
  }

  for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
    free(out_buf.pu1_bufs[i]);
  }
  deleteDecoder(codec);
  return 0;
}