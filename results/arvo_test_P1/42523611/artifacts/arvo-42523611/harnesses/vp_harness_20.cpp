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

static void *iv_aligned_malloc_f(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void iv_aligned_free_f(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;

    /* ---------- Create codec ---------- */
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc_f;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free_f;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) return 0;

    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (codec == NULL) return 0;
    codec->pv_fxns = (void *) &ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);

    /* ---------- Set number of cores (EXPLORATION: a control path) ---------- */
    {
        isvcd_ctl_set_num_cores_ip_t ip;
        isvcd_ctl_set_num_cores_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = (UWORD32) numCores;
        ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
        op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
        isvcd_api_function(codec, (void *) &ip, (void *) &op);
    }

    /* ---------- Set decode mode to full frame decode ---------- */
    {
        ivd_ctl_set_config_ip_t ip;
        ivd_ctl_set_config_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.u4_disp_wd = 0;
        ip.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.e_vid_dec_mode = IVD_DECODE_FRAME;
        ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
        op.u4_size = sizeof(ivd_ctl_set_config_op_t);
        isvcd_api_function(codec, (void *) &ip, (void *) &op);
    }

    /* ---------- Output buffer handle ---------- */
    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    uint32_t width = 0;
    uint32_t height = 0;
    bool haveFrame = false;

    /* The payload is the stream, exactly like the reference harness:
     * (data, size) passed with no re-encoding. We feed the full buffer
     * and advance by bytes consumed. */
    const uint8_t *stream = data;
    size_t remaining = size;

    int decodeCalls = 0;
    const int kMaxDecodeCalls = 100;

    while (remaining > 0 && decodeCalls < kMaxDecodeCalls) {
        decodeCalls++;

        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) stream;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        if (haveFrame) {
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;
        }
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        ret = isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        /* On resolution change, reset and retry same data */
        if (IVD_RES_CHANGED == (err & 0xFF)) {
            isvcd_ctl_reset_ip_t r_ip;
            isvcd_ctl_reset_op_t r_op;
            memset(&r_ip, 0, sizeof(r_ip));
            memset(&r_op, 0, sizeof(r_op));
            r_ip.e_cmd = IVD_CMD_VIDEO_CTL;
            r_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
            r_ip.u4_size = sizeof(isvcd_ctl_reset_ip_t);
            r_op.u4_size = sizeof(isvcd_ctl_reset_op_t);
            isvcd_api_function(codec, (void *) &r_ip, (void *) &r_op);
            continue;
        }

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = (UWORD32) remaining;

        /* Allocate output frame if resolution reported and changed */
        UWORD32 pic_wd = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        UWORD32 pic_ht = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pic_wd && pic_ht && (width != pic_wd || height != pic_ht)) {
            width = std::min(pic_wd, (UWORD32) 10240);
            height = std::min(pic_ht, (UWORD32) 10240);

            for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
                if (outBufHandle.pu1_bufs[i]) {
                    free(outBufHandle.pu1_bufs[i]);
                    outBufHandle.pu1_bufs[i] = NULL;
                }
            }
            memset(&outBufHandle, 0, sizeof(outBufHandle));

            UWORD32 sizeY = width * height;
            UWORD32 sizeUV = sizeY >> 2;
            if (colorFormat == IV_YUV_420P) {
                outBufHandle.u4_num_bufs = 3;
                outBufHandle.u4_min_out_buf_size[0] = sizeY;
                outBufHandle.u4_min_out_buf_size[1] = sizeUV;
                outBufHandle.u4_min_out_buf_size[2] = sizeUV;
                outBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY ? sizeY : 1);
                outBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(sizeUV ? sizeUV : 1);
                outBufHandle.pu1_bufs[2] = (UWORD8 *) malloc(sizeUV ? sizeUV : 1);
            } else {
                outBufHandle.u4_num_bufs = 2;
                outBufHandle.u4_min_out_buf_size[0] = sizeY;
                outBufHandle.u4_min_out_buf_size[1] = sizeY >> 1;
                outBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY ? sizeY : 1);
                outBufHandle.pu1_bufs[1] =
                    (UWORD8 *) malloc((sizeY >> 1) ? (sizeY >> 1) : 1);
            }
            haveFrame = true;
        }

        stream += consumed;
        remaining -= consumed;
    }

    /* ---------- Cleanup ---------- */
    for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
        if (outBufHandle.pu1_bufs[i]) free(outBufHandle.pu1_bufs[i]);
    }

    {
        isvcd_delete_ip_t del_ip;
        isvcd_delete_op_t del_op;
        memset(&del_ip, 0, sizeof(del_ip));
        memset(&del_op, 0, sizeof(del_op));
        del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
        del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
        isvcd_api_function(codec, (void *) &del_ip, (void *) &del_op);
    }

    return 0;
}