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

/* aligned allocator hooks matching the reference harness */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

static const IVD_ARCH_T kArches[] = {
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42, ARCH_ARM_NONEON};

static iv_obj_t *createCodec() {
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    iv_obj_t *codec = NULL;
    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) return NULL;
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

static void setArch(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_num_cores_ip_t cores_ip{};
    isvcd_ctl_set_num_cores_op_t cores_op{};
    /* reuse the arch control struct */
    isvcd_ctl_set_arch_ip_t arch_ip{};
    isvcd_ctl_set_arch_op_t arch_op{};
    arch_ip.u4_size = sizeof(isvcd_ctl_set_arch_ip_t);
    arch_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    arch_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
    arch_ip.u4_arch = arch;
    arch_ip.u4_soc = SOC_GENERIC;
    arch_ip.u4_num_cores = 1;
    arch_op.u4_size = sizeof(isvcd_ctl_set_arch_op_t);
    ivd_api_function(codec, (void *) &arch_ip, (void *) &arch_op);
    (void) cores_ip;
    (void) cores_op;
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t ctl_ip{};
    isvcd_ctl_set_config_op_t ctl_op{};
    ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ctl_ip, (void *) &ctl_op);
}

/* The NEW ROUTE: issue a CTL RESET, which flows isvcd_ctl -> isvcd_reset ->
 * isvcd_init_decoder -> isvcd_free_dynamic_bufs (the exact free site in the
 * crash report). No accepted harness calls this reset path mid-stream. */
static void resetCodec(iv_obj_t *codec) {
    isvcd_ctl_reset_ip_t reset_ip{};
    isvcd_ctl_reset_op_t reset_op{};
    reset_ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
    reset_ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    reset_ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
    reset_op.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);
    ivd_api_function(codec, (void *) &reset_ip, (void *) &reset_op);
}

static void setTgtLayer(iv_obj_t *codec, size_t tgt) {
    isvcd_set_target_layer_ip_t tgt_ip{};
    isvcd_set_target_layer_op_t tgt_op{};
    tgt_ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    tgt_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    tgt_ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    tgt_ip.u1_tgt_dep_id = 255;
    tgt_ip.u1_tgt_quality_id = 15;
    tgt_ip.u1_tgt_temp_id = 7;
    tgt_ip.u1_tgt_priority_id = 63;
    tgt_op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *) &tgt_ip, (void *) &tgt_op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    /* Carve config bytes like the reference harness: color format, cores,
     * arch, target layer are taken from fixed offsets; remainder is the
     * bitstream payload passed to the API untouched. */
    IV_COLOR_FORMAT_T colorFormat = IV_YUV_420P;
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch =
        kArches[data[OFFSET_ARCH] % (sizeof(kArches) / sizeof(kArches[0]))];
    size_t tgtLayer = data[OFFSET_TGT_LAYER] % 3;
    (void) colorFormat;
    (void) numCores;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    setArch(codec, arch);
    setParams(codec, IVD_DECODE_FRAME);
    setTgtLayer(codec, tgtLayer);

    /* Output buffer handle */
    ivd_out_bufdesc_t outBuf{};
    memset(&outBuf, 0, sizeof(outBuf));

    const uint8_t *stream = data;
    size_t streamSize = size;

    const int kMaxCalls = 64;
    int calls = 0;
    size_t offset = 0;

    /* First, run the decode loop exactly as the reference harness maps bytes
     * to the API (same (data,size) -> pv_stream_buffer/u4_num_Bytes), so the
     * recorded PoC reaches the anchored motion-compensation path. Then, at
     * intervals, divert into the CTL RESET route (isvcd_reset) which frees the
     * dynamic buffers — probing whether a subsequent decode re-uses freed
     * motion-compensation state along a path the fix did not harden. */
    while (offset < streamSize && calls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = calls;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *) (stream + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes =
            (UWORD32) (streamSize - offset);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        /* On resolution change, the generic harness resets and re-feeds.
         * Here, do the same via the CTL reset entry point — this is the new
         * route that walks isvcd_ctl -> isvcd_reset -> isvcd_init_decoder ->
         * isvcd_free_dynamic_bufs, the exact allocation/free site named in the
         * crash report, then re-decodes the same bytes against freed state. */
        if (IVD_RES_CHANGED == (err & 0xFF)) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            ret = ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        UWORD32 consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        offset += consumed;
        calls++;

        /* Periodically force a reset mid-stream (not triggered by RES_CHANGED)
         * to exercise the free-then-reuse ordering more aggressively than the
         * reference harness ever does. */
        if ((calls & 7) == 7) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            setTgtLayer(codec, tgtLayer);
        }

        (void) ret;
        if (offset >= streamSize) break;
    }

    /* Flush path: drives end-of-stream handling after possible resets. */
    {
        isvcd_ctl_flush_ip_t flush_ip{};
        isvcd_ctl_flush_op_t flush_op{};
        flush_ip.u4_size = sizeof(isvcd_ctl_flush_ip_t);
        flush_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        flush_ip.e_sub_cmd = IVD_CMD_CTL_FLUSH;
        flush_op.u4_size = sizeof(isvcd_ctl_flush_op_t);
        ivd_api_function(codec, (void *) &flush_ip, (void *) &flush_op);
    }

    deleteCodec(codec);
    return 0;
}