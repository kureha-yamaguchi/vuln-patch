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

static void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void fuzz_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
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
    if (size < OFFSET_MAX) {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;

    /* ---- Create codec ---- */
    iv_obj_t *codec = NULL;
    {
        ih264d_create_ip_t create_ip;
        ih264d_create_op_t create_op;
        memset(&create_ip, 0, sizeof(create_ip));
        memset(&create_op, 0, sizeof(create_op));

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
        if (ret != IV_SUCCESS) {
            return 0;
        }
        codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
        if (codec == NULL) {
            return 0;
        }
    }

    /* ---- Set number of cores (control command: new route) ---- */
    {
        ih264d_ctl_set_num_cores_ip_t ip;
        ih264d_ctl_set_num_cores_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = (UWORD32)numCores;
        ip.u4_size = sizeof(ih264d_ctl_set_num_cores_ip_t);
        op.u4_size = sizeof(ih264d_ctl_set_num_cores_op_t);
        ivd_api_function(codec, (void *)&ip, (void *)&op);
    }

    /* ---- Set decode mode (frame decode) ---- */
    {
        ih264d_ctl_set_config_ip_t ip;
        ih264d_ctl_set_config_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = IVD_DECODE_FRAME;
        ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
        op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
        ivd_api_function(codec, (void *)&ip, (void *)&op);
    }

    /* ---- Output buffer sizing via GETBUFINFO ---- */
    UWORD32 outBufSize[IVD_VIDDEC_MAX_IO_BUFFERS];
    UWORD32 numBufs = 1;
    memset(outBufSize, 0, sizeof(outBufSize));
    {
        ih264d_ctl_getbufinfo_ip_t ip;
        ih264d_ctl_getbufinfo_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
        ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(ih264d_ctl_getbufinfo_ip_t);
        op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(ih264d_ctl_getbufinfo_op_t);
        if (ivd_api_function(codec, (void *)&ip, (void *)&op) == IV_SUCCESS) {
            numBufs = op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
            if (numBufs == 0) numBufs = 1;
            if (numBufs > IVD_VIDDEC_MAX_IO_BUFFERS)
                numBufs = IVD_VIDDEC_MAX_IO_BUFFERS;
            for (UWORD32 i = 0; i < numBufs; i++) {
                outBufSize[i] = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
            }
        }
    }

    /* Allocate output buffers */
    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));
    outBufHandle.u4_num_bufs = numBufs;
    for (UWORD32 i = 0; i < numBufs; i++) {
        UWORD32 sz = outBufSize[i] ? outBufSize[i] : (1024 * 1024);
        outBufHandle.u4_min_out_buf_size[i] = sz;
        outBufHandle.pu1_bufs[i] = (UWORD8 *)malloc(sz);
        if (outBufHandle.pu1_bufs[i] == NULL) {
            /* free previously allocated, delete codec */
            for (UWORD32 j = 0; j < i; j++) free(outBufHandle.pu1_bufs[j]);
            ih264d_delete_ip_t del_ip;
            ih264d_delete_op_t del_op;
            memset(&del_ip, 0, sizeof(del_ip));
            memset(&del_op, 0, sizeof(del_op));
            del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
            del_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
            del_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
            ivd_api_function(codec, (void *)&del_ip, (void *)&del_op);
            return 0;
        }
    }

    /* ---- Decode loop: mirror reference byte-to-API mapping ---- */
    const uint8_t *bs = data;
    size_t remaining = size;
    const int kMaxDecodeCalls = 100;
    int calls = 0;

    while (remaining > 0 && calls < kMaxDecodeCalls) {
        ivd_video_decode_ip_t dec_ip;
        ivd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = 0;
        dec_ip.pv_stream_buffer = (void *)bs;
        dec_ip.u4_num_Bytes = (UWORD32)remaining;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = outBufHandle;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

        size_t consumed = dec_op.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = remaining;

        bs += consumed;
        remaining -= consumed;
        calls++;
    }

    /* ---- Cleanup ---- */
    for (UWORD32 i = 0; i < numBufs; i++) {
        free(outBufHandle.pu1_bufs[i]);
    }
    {
        ih264d_delete_ip_t del_ip;
        ih264d_delete_op_t del_op;
        memset(&del_ip, 0, sizeof(del_ip));
        memset(&del_op, 0, sizeof(del_op));
        del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        del_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
        del_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
        ivd_api_function(codec, (void *)&del_ip, (void *)&del_op);
    }

    return 0;
}