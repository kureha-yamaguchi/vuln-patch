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

static iv_obj_t *createCodec() {
  iv_obj_t *codec = NULL;
  isvcd_create_ip_t create_ip;
  isvcd_create_op_t create_op;
  memset(&create_ip, 0, sizeof(create_ip));
  memset(&create_op, 0, sizeof(create_op));

  create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
  create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
  create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
  create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
  create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
  create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
  create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
  create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

  IV_API_CALL_STATUS_T ret =
      ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
  if (ret != IV_SUCCESS) return NULL;
  codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
  if (codec) {
    codec->pv_fxns = (void *)&ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);
  }
  return codec;
}

static void setNumCores(iv_obj_t *codec, UWORD32 num_cores) {
  isvcd_ctl_set_num_cores_ip_t ip;
  isvcd_ctl_set_num_cores_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));
  ip.s_ivd_ctl_set_num_cores_ip_t.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
  ip.s_ivd_ctl_set_num_cores_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_set_num_cores_ip_t.e_sub_cmd =
      (IVD_CONTROL_API_COMMAND_TYPE_T)IVD_CMD_CTL_SET_NUM_CORES;
  ip.s_ivd_ctl_set_num_cores_ip_t.u4_num_cores = num_cores;
  op.s_ivd_ctl_set_num_cores_op_t.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
  isvcd_ctl_set_config_ip_t ip;
  isvcd_ctl_set_config_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));
  ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
  ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
  ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
  ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
  op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* This is the ROOT-CAUSE trigger: IVD_CMD_VIDEO_CTL reset which runs
 * isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs, freeing
 * dynamic prediction / reference buffers while state may still point into
 * them. We issue it between decode calls to exercise the reset-vs-stale
 * pointer assumption. */
static void resetCodec(iv_obj_t *codec) {
  ivd_ctl_reset_ip_t ip;
  ivd_ctl_reset_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));
  ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
  ip.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.e_sub_cmd = IVD_CMD_CTL_RESET;
  op.u4_size = sizeof(ivd_ctl_reset_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void getBufInfo(iv_obj_t *codec, UWORD32 *num_bufs,
                       UWORD32 sizes[3]) {
  isvcd_ctl_getbufinfo_ip_t ip;
  isvcd_ctl_getbufinfo_op_t op;
  memset(&ip, 0, sizeof(ip));
  memset(&op, 0, sizeof(op));
  ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(isvcd_ctl_getbufinfo_ip_t);
  ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
  op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(isvcd_ctl_getbufinfo_op_t);
  *num_bufs = 0;
  sizes[0] = sizes[1] = sizes[2] = 0;
  if (ivd_api_function(codec, (void *)&ip, (void *)&op) == IV_SUCCESS) {
    UWORD32 n = op.s_ivd_ctl_getbufinfo_op_t.u4_min_num_out_bufs;
    if (n > IVD_VIDDEC_MAX_IO_BUFFERS) n = IVD_VIDDEC_MAX_IO_BUFFERS;
    *num_bufs = n;
    for (UWORD32 i = 0; i < n && i < 3; i++) {
      sizes[i] = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;

  iv_obj_t *codec = createCodec();
  if (!codec) return 0;

  setNumCores(codec, 1);
  setParams(codec, IVD_DECODE_FRAME);

  /* Allocate output buffers */
  UWORD32 num_bufs = 0;
  UWORD32 sizes[3] = {0, 0, 0};
  getBufInfo(codec, &num_bufs, sizes);

  ivd_out_bufdesc_t out_buf;
  memset(&out_buf, 0, sizeof(out_buf));
  if (num_bufs == 0) num_bufs = 3;
  out_buf.u4_num_bufs = num_bufs;
  for (UWORD32 i = 0; i < num_bufs && i < IVD_VIDDEC_MAX_IO_BUFFERS; i++) {
    UWORD32 s = sizes[i];
    if (s == 0) s = 1024 * 1024;
    out_buf.u4_min_out_buf_size[i] = s;
    out_buf.pu1_bufs[i] = (UWORD8 *)malloc(s);
    if (!out_buf.pu1_bufs[i]) {
      for (UWORD32 j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
      // delete codec
      {
        isvcd_delete_ip_t dip;
        isvcd_delete_op_t dop;
        memset(&dip, 0, sizeof(dip));
        memset(&dop, 0, sizeof(dop));
        dip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
        dip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        dop.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
        ivd_api_function(codec, (void *)&dip, (void *)&dop);
      }
      return 0;
    }
  }

  /* Decode loop: feed PoC bytes exactly as the reference harness does.
   * Between iterations, issue a reset-via-CTL command (the root cause of the
   * UAF) so that decode resumes against freed/reallocated dynamic buffers. */
  const uint8_t *p = data;
  size_t remaining = size;
  int call = 0;
  const int kMaxCalls = 100;

  while (remaining > 0 && call < kMaxCalls) {
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = call;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)p;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)remaining;
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

    UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

    /* On resolution change, reset and feed same data again — this is the
     * reset path that frees dynamic buffers (the root cause). */
    if ((err & 0xFF) == IVD_RES_CHANGED) {
      resetCodec(codec);
      ret = ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
    }

    UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (consumed == 0) consumed = 4;
    if (consumed > remaining) consumed = (UWORD32)remaining;

    /* Explore the sibling route: issue a reset between decode calls so the
     * next decode runs against reallocated/freed dynamic buffers while state
     * from the prior decode may still reference the old allocations. The
     * decision is driven by the fuzzed byte stream so libFuzzer controls it. */
    if (call > 0 && (p[0] & 0x1)) {
      resetCodec(codec);
      setParams(codec, IVD_DECODE_FRAME);
    }

    p += consumed;
    remaining -= consumed;
    call++;
    (void)ret;
  }

  /* Free output buffers */
  for (UWORD32 i = 0; i < num_bufs && i < IVD_VIDDEC_MAX_IO_BUFFERS; i++) {
    free(out_buf.pu1_bufs[i]);
  }

  /* Delete codec */
  {
    isvcd_delete_ip_t dip;
    isvcd_delete_op_t dop;
    memset(&dip, 0, sizeof(dip));
    memset(&dop, 0, sizeof(dop));
    dip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    dip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    dop.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *)&dip, (void *)&dop);
  }

  return 0;
}