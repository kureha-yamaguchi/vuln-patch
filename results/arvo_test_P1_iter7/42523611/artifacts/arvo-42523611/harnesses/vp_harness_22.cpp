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

enum
{
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

static void *iv_aligned_malloc_f(void *ctxt, WORD32 alignment, WORD32 size)
{
    void *buf = NULL;
    (void) ctxt;
    if(0 != posix_memalign(&buf, alignment, size))
    {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free_f(void *ctxt, void *buf)
{
    (void) ctxt;
    free(buf);
}

/* ---- create ---- */
static iv_obj_t *create_codec(IV_COLOR_FORMAT_T color_format)
{
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = color_format;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc_f;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free_f;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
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
    ivd_delete_ip_t del_ip{};
    ivd_delete_op_t del_op{};
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(ivd_delete_ip_t);
    del_op.u4_size = sizeof(ivd_delete_op_t);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

/* ---- set num cores via generic ctl ---- */
static void set_num_cores(iv_obj_t *codec, UWORD32 num_cores)
{
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = num_cores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* ---- set decode params ---- */
static void set_params(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode)
{
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};
    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = mode;
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
    op.u4_size = sizeof(ivd_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* ---- RESET: the root-cause trigger (isvcd_ctl -> isvcd_reset) ---- */
static void reset_codec(iv_obj_t *codec)
{
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < OFFSET_MAX)
    {
        return 0;
    }

    IV_COLOR_FORMAT_T color_format =
        kColorFormats[data[OFFSET_COLOR_FORMAT] %
                      (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    UWORD32 num_cores = (data[OFFSET_NUM_CORES] % 4) + 1;
    /* reset cadence derived from fuzz bytes; full range not clamped to "safe" */
    uint8_t reset_period = data[OFFSET_TGT_LAYER];

    iv_obj_t *codec = create_codec(color_format);
    if(!codec)
    {
        return 0;
    }

    set_num_cores(codec, num_cores);
    set_params(codec, IVD_DECODE_FRAME);

    /* Output buffers: give the decoder plenty of room so decode proceeds. */
    const size_t kBufSize = 1024 * 1024;
    const int kNumBufs = 3;
    UWORD8 *bufs[kNumBufs] = {nullptr, nullptr, nullptr};
    for(int i = 0; i < kNumBufs; i++)
    {
        bufs[i] = (UWORD8 *) malloc(kBufSize);
        if(!bufs[i])
        {
            for(int j = 0; j < i; j++) free(bufs[j]);
            delete_codec(codec);
            return 0;
        }
    }

    ivd_out_bufdesc_t out_buf{};
    out_buf.u4_num_bufs = kNumBufs;
    for(int i = 0; i < kNumBufs; i++)
    {
        out_buf.pu1_bufs[i] = bufs[i];
        out_buf.u4_min_out_buf_size[i] = kBufSize;
    }

    /* Decode loop. Feed the WHOLE (data, size) exactly like the reference
     * harness: pv_stream_buffer = data, u4_num_Bytes = size, no prefix
     * consumed and no re-encoding. We advance by bytes consumed. */
    const uint8_t *cur = data;
    size_t remaining = size;
    int call = 0;
    const int kMaxCalls = 100;

    while(remaining > 0 && call < kMaxCalls)
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = call;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) cur;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;

        /* On a resolution change, the reference harness resets and re-feeds the
         * same data. This is exactly the reset-during-decode path that frees
         * the dynamic buffers while downstream state still points into them. */
        if(IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
        {
            reset_codec(codec);
            set_params(codec, IVD_DECODE_FRAME);
            /* re-feed the same chunk after reset */
            dec_op.s_ivd_video_decode_op_t.u4_size =
                sizeof(isvcd_video_decode_op_t);
            ret = ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
            consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        }

        /* EXPLORE: periodically force a reset mid-stream (fuzzer-controlled
         * cadence), then keep decoding into the possibly-reallocated buffers
         * with still-referenced prediction state — the H8 root cause. */
        if(reset_period != 0 && (call % (reset_period + 1)) == reset_period)
        {
            reset_codec(codec);
            set_params(codec, IVD_DECODE_FRAME);
        }

        if(consumed == 0)
        {
            consumed = 4;
        }
        if(consumed > remaining)
        {
            consumed = (UWORD32) remaining;
        }
        cur += consumed;
        remaining -= consumed;
        call++;

        (void) ret;
    }

    delete_codec(codec);
    for(int i = 0; i < kNumBufs; i++)
    {
        free(bufs[i]);
    }

    return 0;
}