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

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))
#define ivd_api_function isvcd_api_function

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

static const IVD_ARCH_T kArches[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] % NELEMENTS(kColorFormats)];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch = kArches[data[OFFSET_ARCH] % NELEMENTS(kArches)];
    (void)arch;

    /* ---- Create the SVC decoder (mirror reference harness) ---- */
    iv_obj_t *pCodec = NULL;

    {
        isvcd_create_ip_t create_ip;
        isvcd_create_op_t create_op;
        memset(&create_ip, 0, sizeof(create_ip));
        memset(&create_op, 0, sizeof(create_op));

        create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
        create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
        if (ret != IV_SUCCESS) {
            return 0;
        }
        pCodec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
        if (pCodec == NULL) {
            return 0;
        }
        pCodec->pv_fxns = (void *)&ivd_api_function;
        pCodec->u4_size = sizeof(iv_obj_t);
    }

    /* ---- NEW ROUTE: set number of cores via VIDEO_CTL ---- */
    {
        isvcd_ctl_set_num_cores_ip_t ip;
        isvcd_ctl_set_num_cores_op_t op;
        memset(&ip, 0, sizeof(ip));
        memset(&op, 0, sizeof(op));
        ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IVD_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = (UWORD32)numCores;
        op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
        ivd_api_function(pCodec, (void *)&ip, (void *)&op);
    }

    /* ---- Allocate output buffers large enough ---- */
    const UWORD32 kWidth = 1920;
    const UWORD32 kHeight = 1088;

    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    UWORD32 sizeY = kWidth * kHeight;
    UWORD32 sizeUV = sizeY >> 2;
    outBufHandle.u4_num_bufs = 3;
    outBufHandle.u4_min_num_bufs = 3;
    outBufHandle.u4_min_out_buf_size[0] = sizeY;
    outBufHandle.u4_min_out_buf_size[1] = sizeUV;
    outBufHandle.u4_min_out_buf_size[2] = sizeUV;
    outBufHandle.pu1_bufs[0] = (UWORD8 *)malloc(sizeY);
    outBufHandle.pu1_bufs[1] = (UWORD8 *)malloc(sizeUV);
    outBufHandle.pu1_bufs[2] = (UWORD8 *)malloc(sizeUV);

    if (!outBufHandle.pu1_bufs[0] || !outBufHandle.pu1_bufs[1] ||
        !outBufHandle.pu1_bufs[2]) {
        free(outBufHandle.pu1_bufs[0]);
        free(outBufHandle.pu1_bufs[1]);
        free(outBufHandle.pu1_bufs[2]);
        {
            ivd_delete_ip_t d_ip;
            ivd_delete_op_t d_op;
            memset(&d_ip, 0, sizeof(d_ip));
            memset(&d_op, 0, sizeof(d_op));
            d_ip.u4_size = sizeof(ivd_delete_ip_t);
            d_ip.e_cmd = IVD_CMD_DELETE;
            d_op.u4_size = sizeof(ivd_delete_op_t);
            ivd_api_function(pCodec, (void *)&d_ip, (void *)&d_op);
        }
        return 0;
    }

    /* ---- Decode loop: feed the PoC bytes to the SVC decoder.
     *      The remainder (after the option bytes) is the stream buffer.
     *      Keep the reference mapping: the WHOLE (data, size) goes in as
     *      stream buffer so the PoC triggers the inter-pred path. ---- */

    size_t offset = 0;
    const size_t kMaxDecodeCalls = 128;
    size_t calls = 0;

    while (offset < size && calls < kMaxDecodeCalls) {
        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = (UWORD32)calls;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *)(data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)(size - offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(pCodec, (void *)&dec_ip, (void *)&dec_op);
        (void)ret;

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) {
            consumed = 4;
        }
        offset += consumed;
        calls++;

        if (dec_op.s_ivd_video_decode_op_t.u4_error_code != 0 &&
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF) ==
                IVD_RES_CHANGED) {
            /* NEW ROUTE: trigger reset through VIDEO_CTL and re-feed same
             * bytes, driving the same parsed state through isvcd_reset /
             * isvcd_init_decoder (the free path named in the crash report). */
            isvcd_ctl_reset_ip_t r_ip;
            isvcd_ctl_reset_op_t r_op;
            memset(&r_ip, 0, sizeof(r_ip));
            memset(&r_op, 0, sizeof(r_op));
            r_ip.u4_size = sizeof(isvcd_ctl_reset_ip_t);
            r_ip.e_cmd = IVD_CMD_VIDEO_CTL;
            r_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IVD_CMD_CTL_RESET;
            r_op.u4_size = sizeof(isvcd_ctl_reset_op_t);
            ivd_api_function(pCodec, (void *)&r_ip, (void *)&r_op);
            /* re-feed whole input from start once */
            offset = 0;
        }
    }

    /* ---- NEW ROUTE: flush and drain any pending frames through VIDEO_CTL ---- */
    {
        ivd_ctl_flush_ip_t f_ip;
        ivd_ctl_flush_op_t f_op;
        memset(&f_ip, 0, sizeof(f_ip));
        memset(&f_op, 0, sizeof(f_op));
        f_ip.u4_size = sizeof(ivd_ctl_flush_ip_t);
        f_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        f_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IVD_CMD_CTL_FLUSH;
        f_op.u4_size = sizeof(ivd_ctl_flush_op_t);
        ivd_api_function(pCodec, (void *)&f_ip, (void *)&f_op);

        for (int i = 0; i < 8; i++) {
            isvcd_video_decode_ip_t dec_ip;
            isvcd_video_decode_op_t dec_op;
            memset(&dec_ip, 0, sizeof(dec_ip));
            memset(&dec_op, 0, sizeof(dec_op));

            dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
            dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
            dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
            dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = 0;
            dec_ip.s_ivd_video_decode_ip_t.u4_size =
                sizeof(isvcd_video_decode_ip_t);
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;
            dec_op.s_ivd_video_decode_op_t.u4_size =
                sizeof(isvcd_video_decode_op_t);

            IV_API_CALL_STATUS_T ret =
                ivd_api_function(pCodec, (void *)&dec_ip, (void *)&dec_op);
            if (ret != IV_SUCCESS) break;
            if (dec_op.s_ivd_video_decode_op_t.u4_output_present == 0) break;
        }
    }

    /* ---- Teardown ---- */
    {
        ivd_delete_ip_t d_ip;
        ivd_delete_op_t d_op;
        memset(&d_ip, 0, sizeof(d_ip));
        memset(&d_op, 0, sizeof(d_op));
        d_ip.u4_size = sizeof(ivd_delete_ip_t);
        d_ip.e_cmd = IVD_CMD_DELETE;
        d_op.u4_size = sizeof(ivd_delete_op_t);
        ivd_api_function(pCodec, (void *)&d_ip, (void *)&d_op);
    }

    free(outBufHandle.pu1_bufs[0]);
    free(outBufHandle.pu1_bufs[1]);
    free(outBufHandle.pu1_bufs[2]);

    return 0;
}