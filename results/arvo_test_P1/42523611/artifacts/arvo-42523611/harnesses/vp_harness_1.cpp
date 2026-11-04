/******************************************************************************
 * SVC decoder fuzzer harness — variant-analysis of the heap-use-after-free in
 * ih264_inter_pred_luma_vert_ssse3 reached via the SVC enhancement-layer
 * inter-prediction path (isvcd_decode_recon_tfr_nmb_non_base_lyr ->
 * ih264d_motion_compensate_mp).
 *
 * Root cause: dynamic buffers are freed (isvcd_free_dynamic_bufs during a
 * reset/reinit triggered mid-decode, e.g. by resolution change) while the
 * motion-compensation path still holds pointers into them.  A sibling bug is
 * any OTHER input/call-path that drives the enhancement-layer MC path after a
 * buffer reallocation/reset.
 *
 * Strategy:
 *   - keep the reference harness's byte->API mapping: feed (data,size) whole,
 *     unmodified, as the stream buffer to IVD_CMD_VIDEO_DECODE;
 *   - diverge by feeding the SAME bitstream repeatedly across decode calls so
 *     that a resolution-change-induced reset (which frees dynamic buffers) is
 *     followed by continued decode of the same buffer — stressing the
 *     free/use interleaving that the crash report captured.
 *   - a few carved config bytes vary architecture / tgt-layer / color format
 *     so the SSSE3 vertical-luma filter (the crash frame) is actually selected.
 *****************************************************************************/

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

const IV_COLOR_FORMAT_T kColorFormats[] = {IV_YUV_420P, IV_YUV_420SP_UV,
                                           IV_YUV_420SP_VU};
const IVD_ARCH_T kArchitectures[] = {ARCH_X86_SSSE3, ARCH_X86_SSE42,
                                     ARCH_X86_GENERIC, ARCH_ARM_NONEON};

void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void)ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

// --- minimal codec lifecycle driven directly through the public SVC API -----

iv_obj_t *createCodec(IV_COLOR_FORMAT_T colorFormat) {
    iv_obj_t *codec = nullptr;

    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(nullptr, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) {
        return nullptr;
    }
    codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *)&ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *)&delete_ip, (void *)&delete_op);
}

void setArchitecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    // reuse the arch-set control: build the generic set-config path
    ih264d_ctl_set_processor_ip_t arch_ip{};
    ih264d_ctl_set_processor_op_t arch_op{};
    arch_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    arch_ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
    arch_ip.u4_arch = arch;
    arch_ip.u4_soc = SOC_GENERIC;
    arch_ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
    arch_op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *)&arch_ip, (void *)&arch_op);
    (void)ip;
    (void)op;
}

void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ih264d_ctl_set_config_ip_t ip{};
    ih264d_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

void setTgtLayer(iv_obj_t *codec, UWORD32 resId, UWORD32 qId) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u4_tgt_lyr_id = resId;
    ip.u4_tgt_qlty_id = qId;
    ip.u4_tgt_temp_id = 0;
    ip.u4_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

void setNumCores(iv_obj_t *codec, UWORD32 numCores) {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few config bytes + a meaningful bitstream.  The reference seed is
    // ~18KB; still accept small inputs so mutation can explore edges.
    if (size < 8) {
        return 0;
    }

    // Carve a small config header (mirrors the reference harness OFFSET_* idea)
    // from the leading bytes, WITHOUT consuming them away from the stream: the
    // stream buffer passed to decode must stay identical to the PoC so the
    // seed remains a valid trigger. We only *read* these bytes for config.
    const uint8_t cfgColor = data[0];
    const uint8_t cfgArch = data[1];
    const uint8_t cfgTgt = data[2];

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[cfgColor % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    IVD_ARCH_T arch =
        kArchitectures[cfgArch % (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
    UWORD32 tgtLayer = cfgTgt % 3;  // 0..2 enhancement layers

    iv_obj_t *codec = createCodec(colorFormat);
    if (!codec) {
        return 0;
    }

    setArchitecture(codec, arch);
    setNumCores(codec, 1);
    setParams(codec, IVD_DECODE_FRAME);
    setTgtLayer(codec, tgtLayer, 0);

    // Output buffer handle — mirror reference: provide generously sized buffers
    // so a resolution change does not fail on output buffer validation and the
    // MC path is actually entered.
    ivd_out_bufdesc_t outBuf{};
    const UWORD32 kBufSz = 1920 * 1088 * 2;
    UWORD8 *bufs[3] = {nullptr, nullptr, nullptr};
    outBuf.u4_num_bufs = 3;
    for (int i = 0; i < 3; i++) {
        bufs[i] = (UWORD8 *)malloc(kBufSz);
        outBuf.pu1_bufs[i] = bufs[i];
        outBuf.u4_min_out_buf_size[i] = kBufSz;
        if (!bufs[i]) {
            // fall back to single plane sizes if allocation is large
            outBuf.u4_min_out_buf_size[i] = 0;
        }
    }

    // Feed the whole input as the stream buffer repeatedly.  The repeated feed
    // of the SAME bytes is the divergence from the reference harness: it drives
    // the enhancement-layer decode path through a potential mid-stream reset
    // (resolution change) that frees dynamic buffers, then re-enters MC on the
    // same buffer — the free/use interleaving behind the reported UAF.
    const int kMaxCalls = 6;
    size_t offset = 0;

    for (int call = 0; call < kMaxCalls; call++) {
        if (offset >= size) {
            offset = 0;  // replay from start to re-enter decode on same data
        }

        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = call;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *)(data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)(size - offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        // On a resolution change, the decoder expects a reset + re-feed; do
        // exactly that (as the reference harness does) so the dynamic-buffer
        // free in isvcd_init_decoder runs, then re-enter decode on the SAME
        // bytes — this is the precise sequence that frees then re-uses the MC
        // buffers in the crash report.
        if (IVD_RES_CHANGED == (err & 0xFF)) {
            isvcd_ctl_reset_ip_t rip{};
            isvcd_ctl_reset_op_t rop{};
            rip.e_cmd = IVD_CMD_VIDEO_CTL;
            rip.e_sub_cmd = IVD_CMD_CTL_RESET;
            rip.u4_size = sizeof(isvcd_ctl_reset_ip_t);
            rop.u4_size = sizeof(isvcd_ctl_reset_op_t);
            ivd_api_function(codec, (void *)&rip, (void *)&rop);

            // re-apply config that reset may have cleared
            setParams(codec, IVD_DECODE_FRAME);
            setTgtLayer(codec, tgtLayer, 0);

            // immediately re-decode same data
            ret = ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
            err = dec_op.s_ivd_video_decode_op_t.u4_error_code;
        }

        UWORD32 consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) {
            consumed = 4;
        }
        offset += consumed;

        (void)ret;
    }

    // Drain any pending display frames to exercise the output path too.
    {
        ivd_get_display_frame_ip_t gip{};
        ivd_get_display_frame_op_t gop{};
        gip.e_cmd = IVD_CMD_GET_DISPLAY_FRAME;
        gip.s_out_buffer = outBuf;
        gip.u4_size = sizeof(ivd_get_display_frame_ip_t);
        gop.u4_size = sizeof(ivd_get_display_frame_op_t);
        ivd_api_function(codec, (void *)&gip, (void *)&gop);
    }

    deleteCodec(codec);

    for (int i = 0; i < 3; i++) {
        free(bufs[i]);
    }

    return 0;
}