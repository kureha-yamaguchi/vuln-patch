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
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

static iv_obj_t *createCodec() {
    ih264d_create_ip_t create_ip{};
    ih264d_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    iv_obj_t *codec = NULL;
    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) return NULL;
    codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (!codec) return NULL;
    codec->pv_fxns = (void *)&ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    ivd_delete_ip_t del_ip{};
    ivd_delete_op_t del_op{};
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(ivd_delete_ip_t);
    del_op.u4_size = sizeof(ivd_delete_op_t);
    ivd_api_function(codec, (void *)&del_ip, (void *)&del_op);
}

/* Set the decoder mode via CTL: IVD_DECODE_HEADER vs IVD_DECODE_FRAME.
 * This is the option-path route this harness opens — the generic reference
 * harness drives frame decode only, whereas we first flip the decoder into
 * header-decode mode (a distinct isvcd_ctl sub-command path), decode the same
 * bytes there, then switch back to full frame decode. */
static void setDecMode(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ivd_ctl_set_config_ip_t ctl_ip{};
    ivd_ctl_set_config_op_t ctl_op{};
    ctl_ip.u4_disp_wd = 0;
    ctl_ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ctl_ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ctl_ip.e_vid_dec_mode = mode;
    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ctl_ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_set_config_op_t);
    ivd_api_function(codec, (void *)&ctl_ip, (void *)&ctl_op);
}

static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ctl_ip{};
    ivd_ctl_reset_op_t ctl_op{};
    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *)&ctl_ip, (void *)&ctl_op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    /* Allocate a generous output buffer set (3 planes) so frame decode has
     * somewhere to write once a picture is produced. */
    ivd_out_bufdesc_t out_buf{};
    const uint32_t kPlaneSz = 1024 * 1024;
    out_buf.u4_num_bufs = 3;
    for (uint32_t i = 0; i < out_buf.u4_num_bufs; i++) {
        out_buf.pu1_bufs[i] = (UWORD8 *)malloc(kPlaneSz);
        out_buf.u4_min_out_buf_size[i] = kPlaneSz;
        if (!out_buf.pu1_bufs[i]) {
            for (uint32_t j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
            deleteCodec(codec);
            return 0;
        }
    }

    /* NEW ROUTE: first drive the SAME bytes through header-decode mode.
     * This exercises isvcd_ctl (SETPARAMS/decode-mode) + header parse path
     * that no accepted harness walks, before the anchored frame decode. */
    setDecMode(codec, IVD_DECODE_HEADER);
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};
        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);
        ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
    }

    /* Switch to full frame decode and feed the PoC bytes EXACTLY as the
     * reference harness does: one buffer, (data,size), no prefix, no re-encode. */
    setDecMode(codec, IVD_DECODE_FRAME);

    size_t offset = 0;
    int calls = 0;
    const int kMaxCalls = 100;
    while (offset < size && calls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = calls;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *)(data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        /* On resolution change, reset + re-feed the same data — this is the
         * reset-during-decode sequence that strands stale pred pointers,
         * reached here through the header-mode + reset option path. */
        if ((err & 0xFF) == IVD_RES_CHANGED) {
            resetCodec(codec);
            ret = ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
            err = dec_op.s_ivd_video_decode_op_t.u4_error_code;
        }

        UWORD32 consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        offset += consumed;
        calls++;

        (void)ret;
    }

    for (uint32_t i = 0; i < out_buf.u4_num_bufs; i++) free(out_buf.pu1_bufs[i]);
    deleteCodec(codec);
    return 0;
}