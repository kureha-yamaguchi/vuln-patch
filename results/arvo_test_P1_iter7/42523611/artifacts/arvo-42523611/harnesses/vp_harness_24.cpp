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

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size)
{
    (void) ctxt;
    void *buf = NULL;
    if(0 != posix_memalign(&buf, alignment, size))
    {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf)
{
    (void) ctxt;
    free(buf);
}

/* Create an SVC decoder handle. Returns NULL on failure. */
static iv_obj_t *create_codec()
{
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
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if(ret != IV_SUCCESS)
    {
        return NULL;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if(codec)
    {
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void delete_codec(iv_obj_t *codec)
{
    if(!codec) return;
    ivd_delete_ip_t del_ip;
    ivd_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.u4_size = sizeof(del_ip);
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_op.u4_size = sizeof(del_op);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

/* Set decode mode (decode header vs full frame). */
static void set_params(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode)
{
    ivd_ctl_set_config_ip_t ip;
    ivd_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = mode;
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    op.u4_size = sizeof(op);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* NEW ROUTE: issue a generic CTL reset -> isvcd_ctl -> isvcd_reset ->
 * isvcd_init_decoder -> isvcd_free_dynamic_bufs. This is the free side of the
 * use-after-free root cause. */
static void reset_codec(iv_obj_t *codec)
{
    ivd_ctl_reset_ip_t ip;
    ivd_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 1) return 0;

    iv_obj_t *codec = create_codec();
    if(!codec)
    {
        return 0;
    }

    /* First decode the header so that decoder is initialised, exactly like the
     * reference harness: same bytes, IVD_CMD_VIDEO_DECODE, no prefix. */
    set_params(codec, IVD_DECODE_HEADER);

    /* Output buffer: one plane, generous size. */
    static UWORD8 *s_buf = NULL;
    static const UWORD32 kBufSize = 1920 * 1088 * 3 / 2;
    if(!s_buf)
    {
        s_buf = (UWORD8 *) malloc(kBufSize);
    }
    if(!s_buf)
    {
        delete_codec(codec);
        return 0;
    }

    ivd_out_bufdesc_t out_buf;
    memset(&out_buf, 0, sizeof(out_buf));
    out_buf.u4_num_bufs = 1;
    out_buf.pu1_bufs[0] = s_buf;
    out_buf.u4_min_out_buf_size[0] = kBufSize;

    /* Header decode pass over the whole input (same byte mapping as the
     * reference harness: full (data,size) to the decode API). */
    {
        size_t offset = 0;
        int guard = 0;
        while(offset < size && guard < 64)
        {
            isvcd_video_decode_ip_t dec_ip;
            isvcd_video_decode_op_t dec_op;
            memset(&dec_ip, 0, sizeof(dec_ip));
            memset(&dec_op, 0, sizeof(dec_op));

            dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
            dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
            dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
            dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
                (void *) (data + offset);
            dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

            dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

            UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
            if(consumed == 0) consumed = 4;
            offset += consumed;
            guard++;
        }
    }

    /* Switch to full frame decode. */
    set_params(codec, IVD_DECODE_FRAME);

    /* Main decode loop — feeds the PoC bytes to the decode API exactly like the
     * reference harness (full (data,size), IVD_CMD_VIDEO_DECODE, no prefix),
     * but interleaves a CTL reset between decode calls. The reset frees the
     * dynamic buffers (isvcd_free_dynamic_bufs) while downstream slice state
     * may still point into them -> motion compensation reads freed memory. */
    {
        size_t offset = 0;
        int call = 0;
        /* Derive a reset cadence from the input so the fuzzer can control
         * WHEN the free happens relative to the decode progress. Give it the
         * whole 0..255 range (0 => never reset, otherwise every N calls). */
        uint8_t reset_period = data[0];

        while(offset < size && call < 128)
        {
            isvcd_video_decode_ip_t dec_ip;
            isvcd_video_decode_op_t dec_op;
            memset(&dec_ip, 0, sizeof(dec_ip));
            memset(&dec_op, 0, sizeof(dec_op));

            dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
            dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
            dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
            dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
                (void *) (data + offset);
            dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

            dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

            /* On resolution change, reset and re-feed — mirrors the reference
             * harness and is itself a reset-realloc path. */
            if(IVD_RES_CHANGED ==
               (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
            {
                reset_codec(codec);
                set_params(codec, IVD_DECODE_FRAME);
                ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
            }

            UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
            if(consumed == 0) consumed = 4;
            offset += consumed;
            call++;

            /* NEW ROUTE: periodically force the free side mid-stream. */
            if(reset_period != 0 && (call % (reset_period ? reset_period : 1)) == 0)
            {
                reset_codec(codec);
                set_params(codec, IVD_DECODE_FRAME);
            }
        }
    }

    delete_codec(codec);
    return 0;
}