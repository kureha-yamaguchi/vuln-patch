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

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    /* ---------- Create codec ---------- */
    iv_obj_t *codec = nullptr;
    {
        isvcd_create_ip_t create_ip{};
        isvcd_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
        if (ret != IV_SUCCESS) {
            return 0;
        }
        codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
        if (codec == nullptr) {
            return 0;
        }
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }

    /* ---------- Set params: decode mode ---------- */
    {
        isvcd_ctl_set_config_ip_t ctl_ip{};
        isvcd_ctl_set_config_op_t ctl_op{};

        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = IVD_DECODE_FRAME;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
        ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

        ivd_api_function(codec, (void *) &ctl_ip, (void *) &ctl_op);
    }

    /* ---------- Allocate output buffers (generous fixed sizes) ---------- */
    ivd_out_bufdesc_t out_buf;
    memset(&out_buf, 0, sizeof(out_buf));
    {
        /* query the required buffer size */
        isvcd_ctl_getbufinfo_ip_t getbuf_ip{};
        isvcd_ctl_getbufinfo_op_t getbuf_op{};
        getbuf_ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        getbuf_ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
        getbuf_ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(isvcd_ctl_getbufinfo_ip_t);
        getbuf_op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(isvcd_ctl_getbufinfo_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &getbuf_ip, (void *) &getbuf_op);

        UWORD32 num_bufs = getbuf_op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
        if (ret != IV_SUCCESS || num_bufs == 0) {
            num_bufs = 3;
        }
        if (num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS) {
            num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
        }

        out_buf.u4_num_bufs = num_bufs;
        for (UWORD32 i = 0; i < num_bufs; i++) {
            UWORD32 sz = getbuf_op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
            if (sz == 0) sz = 1024 * 1024;
            out_buf.u4_min_out_buf_size[i] = sz;
            out_buf.pu1_bufs[i] = (UWORD8 *) malloc(sz);
            if (out_buf.pu1_bufs[i] == nullptr) {
                /* cleanup and bail */
                for (UWORD32 j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
                isvcd_delete_ip_t del_ip{};
                isvcd_delete_op_t del_op{};
                del_ip.s_ivd_delete_ip_t.e_cmd =
                    (IVD_API_COMMAND_TYPE_T) IVD_CMD_DELETE;
                del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
                del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
                ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
                return 0;
            }
        }
    }

    /* ---------- Decode loop: feed the FULL (data,size) exactly ---------- */
    const uint8_t *cur = data;
    size_t remaining = size;
    const int kMaxDecodeCalls = 100;

    for (int call = 0; call < kMaxDecodeCalls && remaining > 0; call++) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) cur;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        (void) ret;

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = (UWORD32) remaining;

        cur += consumed;
        remaining -= consumed;
    }

    /* ---------- Cleanup ---------- */
    for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
        if (out_buf.pu1_bufs[i]) free(out_buf.pu1_bufs[i]);
    }

    {
        isvcd_delete_ip_t del_ip{};
        isvcd_delete_op_t del_op{};
        del_ip.s_ivd_delete_ip_t.e_cmd = (IVD_API_COMMAND_TYPE_T) IVD_CMD_DELETE;
        del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
        del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
        ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
    }

    return 0;
}