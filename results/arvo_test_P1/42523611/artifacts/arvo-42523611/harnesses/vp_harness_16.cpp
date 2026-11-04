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
  if (0 != posix_memalign(&buf, alignment, size)) {
    return NULL;
  }
  return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
  (void)ctxt;
  free(buf);
}

static iv_obj_t *createCodec() {
  iv_obj_t *codec = NULL;
  isvcd_create_ip_t create_ip{};
  isvcd_create_op_t create_op{};

  create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
  create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
  create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
  create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
  create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
  create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
  create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
  create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

  IV_API_CALL_STATUS_T ret =
      ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
  if (ret != IV_SUCCESS) {
    return NULL;
  }
  codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
  codec->pv_fxns = (void *)&ivd_api_function;
  codec->u4_size = sizeof(iv_obj_t);
  return codec;
}

static void deleteCodec(iv_obj_t *codec) {
  isvcd_delete_ip_t delete_ip{};
  isvcd_delete_op_t delete_op{};
  delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
  delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
  delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
  ivd_api_function(codec, (void *)&delete_ip, (void *)&delete_op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
  isvcd_ctl_set_config_ip_t ip{};
  isvcd_ctl_set_config_op_t op{};

  ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
  ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
  ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
  ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
  ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
  op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setCores(iv_obj_t *codec, UWORD32 numCores) {
  isvcd_ctl_set_num_cores_ip_t ip{};
  isvcd_ctl_set_num_cores_op_t op{};
  ip.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IVD_CMD_CTL_SET_NUM_CORES;
  ip.u4_num_cores = numCores;
  ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
  op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setArch(iv_obj_t *codec, IVD_ARCH_T arch) {
  isvcd_set_architecture_ip_t ip{};
  isvcd_set_architecture_op_t op{};
  ip.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.e_sub_cmd =
      (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_ARCHITECTURE;
  ip.e_arch = arch;
  ip.e_soc = SOC_GENERIC;
  ip.u4_size = sizeof(isvcd_set_architecture_ip_t);
  op.u4_size = sizeof(isvcd_set_architecture_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setTgtLayer(iv_obj_t *codec, UWORD8 tgtLayer) {
  isvcd_set_target_layer_ip_t ip{};
  isvcd_set_target_layer_op_t op{};
  ip.e_cmd = IVD_CMD_VIDEO_CTL;
  ip.e_sub_cmd =
      (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
  ip.u1_tgt_dep_id = tgtLayer;
  ip.u1_tgt_quality_id = tgtLayer;
  ip.u1_tgt_temp_id = tgtLayer;
  ip.u1_tgt_priority_id = 0;
  ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
  op.u4_size = sizeof(isvcd_set_target_layer_op_t);
  ivd_api_function(codec, (void *)&ip, (void *)&op);
}

enum {
  OFFSET_COLOR_FORMAT = 6,
  OFFSET_NUM_CORES,
  OFFSET_ARCH,
  OFFSET_TGT_LAYER,
  OFFSET_MAX,
};

const IVD_ARCH_T kArches[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < OFFSET_MAX) {
    return 0;
  }

  size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
  IVD_ARCH_T arch =
      kArches[data[OFFSET_ARCH] % (sizeof(kArches) / sizeof(kArches[0]))];
  UWORD8 tgtLayer = (UWORD8)(data[OFFSET_TGT_LAYER] % 3);

  iv_obj_t *codec = createCodec();
  if (codec == NULL) {
    return 0;
  }

  /* Open a new route into the decode region: drive the target-layer control
   * path and the core/arch configuration before decoding. These exercise
   * isvcd_ctl and the SVC layer selection used inside the enhancement-layer
   * motion compensation path reached by the crash. */
  setArch(codec, arch);
  setCores(codec, (UWORD32)numCores);
  setTgtLayer(codec, tgtLayer);
  setParams(codec, IVD_DECODE_FRAME);

  /* Output buffers. */
  ivd_out_bufdesc_t outBufHandle;
  memset(&outBufHandle, 0, sizeof(outBufHandle));
  const uint32_t kMaxBufSize = 1024 * 1024 * 4;
  outBufHandle.u4_num_bufs = 3;
  for (uint32_t i = 0; i < outBufHandle.u4_num_bufs; i++) {
    outBufHandle.u4_min_out_buf_size[i] = kMaxBufSize;
    outBufHandle.pu1_bufs[i] = (UWORD8 *)malloc(kMaxBufSize);
    if (outBufHandle.pu1_bufs[i] == NULL) {
      for (uint32_t j = 0; j < i; j++) free(outBufHandle.pu1_bufs[j]);
      deleteCodec(codec);
      return 0;
    }
  }

  const uint8_t *pData = data;
  size_t remaining = size;
  int decodeCalls = 0;
  const int kMaxDecodeCalls = 100;

  while (remaining > 0 && decodeCalls < kMaxDecodeCalls) {
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)pData;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = remaining;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

    size_t bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (bytesConsumed == 0) {
      bytesConsumed = 4;
    }
    if (bytesConsumed > remaining) {
      bytesConsumed = remaining;
    }
    pData += bytesConsumed;
    remaining -= bytesConsumed;
    decodeCalls++;
  }

  for (uint32_t i = 0; i < outBufHandle.u4_num_bufs; i++) {
    free(outBufHandle.pu1_bufs[i]);
  }
  deleteCodec(codec);
  return 0;
}