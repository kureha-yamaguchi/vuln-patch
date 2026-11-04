#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "ih264_typedefs.h"
#include "ithread.h"
#include "iv.h"
#include "ivd.h"
#include "ih264d.h"
#include "isvcd.h"

#define ivd_api_function isvcd_api_function

static void *iv_aligned_malloc_f(void *ctxt, WORD32 alignment, WORD32 size) {
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

static void iv_aligned_free_f(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

/* ---- create ---- */
static iv_obj_t *createDecoder() {
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc_f;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free_f;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    iv_obj_t *codec = NULL;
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

static void deleteDecoder(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *)&del_ip, (void *)&del_op);
}

/* ---- set number of cores ---- */
static void setCores(iv_obj_t *codec, UWORD32 numCores) {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* ---- set architecture ---- */
static void setArchitecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_processor_ip_t ip{};
    isvcd_ctl_set_processor_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* ---- set target layer ---- */
static void setTgtLayer(iv_obj_t *codec, UWORD8 tgtLayer) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_temp_id = 0;
    ip.u1_tgt_dep_id = tgtLayer;
    ip.u1_tgt_quality_id = 0;
    ip.u1_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* ---- set params (decode mode) ---- */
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

/* ---- reset (the free path involved in the UAF) ---- */
static void resetDecoder(iv_obj_t *codec) {
    isvcd_ctl_reset_ip_t rip{};
    isvcd_ctl_reset_op_t rop{};
    rip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    rip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
    rip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
    rop.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);
    ivd_api_function(codec, (void *)&rip, (void *)&rop);
}

static const IVD_ARCH_T kArchs[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    /* Config bytes mirror the reference harness header layout */
    size_t colorIdx    = data[OFFSET_COLOR_FORMAT];
    size_t numCores    = (data[OFFSET_NUM_CORES] % 4) + 1;
    size_t archIdx     = data[OFFSET_ARCH] % (sizeof(kArchs) / sizeof(kArchs[0]));
    size_t tgtLayer    = data[OFFSET_TGT_LAYER] % 2;
    (void)colorIdx;

    iv_obj_t *codec = createDecoder();
    if (!codec) return 0;

    setArchitecture(codec, kArchs[archIdx]);
    setCores(codec, (UWORD32)numCores);
    setParams(codec, IVD_DECODE_FRAME);
    setTgtLayer(codec, (UWORD8)tgtLayer);

    /* Allocate output buffers generously */
    const UWORD32 kMaxW = 1920, kMaxH = 1088;
    ivd_out_bufdesc_t outBuf;
    memset(&outBuf, 0, sizeof(outBuf));
    outBuf.u4_num_bufs = 3;
    size_t ySize = (size_t)kMaxW * kMaxH;
    size_t cSize = ySize / 4;
    outBuf.u4_min_out_buf_size[0] = ySize;
    outBuf.u4_min_out_buf_size[1] = cSize;
    outBuf.u4_min_out_buf_size[2] = cSize;
    outBuf.pu1_bufs[0] = (UWORD8 *)malloc(ySize);
    outBuf.pu1_bufs[1] = (UWORD8 *)malloc(cSize);
    outBuf.pu1_bufs[2] = (UWORD8 *)malloc(cSize);
    if (!outBuf.pu1_bufs[0] || !outBuf.pu1_bufs[1] || !outBuf.pu1_bufs[2]) {
        free(outBuf.pu1_bufs[0]);
        free(outBuf.pu1_bufs[1]);
        free(outBuf.pu1_bufs[2]);
        deleteDecoder(codec);
        return 0;
    }

    /* Anchor: feed the whole (data, size) as the stream, exactly like the
     * reference harness decodeFrame does — no re-encoding, no length prefix. */
    const uint8_t *stream = data;
    size_t streamSize = size;

    const int kMaxCalls = 16;
    int calls = 0;
    size_t offset = 0;

    while (offset < streamSize && calls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *)(stream + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes =
            (UWORD32)(streamSize - offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

        UWORD32 consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;

        /* EXPLORE: on a resolution change, reset (the free path) then
         * re-feed the SAME bytes — this re-drives the parsed state through
         * the reset/realloc path that frees the dynamic buffers, which is
         * the sibling-reaching route into the inter-pred region. */
        if ((dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF) ==
            IVD_RES_CHANGED) {
            resetDecoder(codec);
            dec_op.s_ivd_video_decode_op_t.u4_size =
                sizeof(isvcd_video_decode_op_t);
            ret = ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
            consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        }
        (void)ret;

        if (consumed == 0) consumed = 4;
        offset += consumed;
        calls++;
    }

    free(outBuf.pu1_bufs[0]);
    free(outBuf.pu1_bufs[1]);
    free(outBuf.pu1_bufs[2]);
    deleteDecoder(codec);
    return 0;
}