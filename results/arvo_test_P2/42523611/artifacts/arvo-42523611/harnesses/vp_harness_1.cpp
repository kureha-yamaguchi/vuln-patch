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

/* ---- aligned alloc callbacks required by the codec ---- */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size)
{
    void *buf = NULL;
    (void) ctxt;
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

static iv_obj_t *createCodec()
{
    iv_obj_t *codec = nullptr;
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
        isvcd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if(ret != IV_SUCCESS)
    {
        return nullptr;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if(codec)
    {
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void deleteCodec(iv_obj_t *codec)
{
    if(!codec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
}

static void setCores(iv_obj_t *codec, UWORD32 numCores)
{
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setTgtLayer(iv_obj_t *codec, UWORD32 tgtLayer)
{
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u4_tgt_layer_id = tgtLayer;
    ip.u4_tgt_quality_id = 0;
    ip.u4_tgt_temp_id = (UWORD8) -1;
    ip.u4_tgt_priority_id = (UWORD8) -1;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode)
{
    isvcd_ctl_set_config_ip_t ip{};
    isvcd_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ip);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(op);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void getBufInfoAndAlloc(iv_obj_t *codec, ivd_out_bufdesc_t *outBuf)
{
    isvcd_ctl_getbufinfo_ip_t ip{};
    isvcd_ctl_getbufinfo_op_t op{};
    ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(ip);
    op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(op);
    if(isvcd_api_function(codec, (void *) &ip, (void *) &op) != IV_SUCCESS)
    {
        return;
    }

    memset(outBuf, 0, sizeof(*outBuf));
    outBuf->u4_num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_min_num_out_bufs;
    if(outBuf->u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
        outBuf->u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
    for(UWORD32 i = 0; i < outBuf->u4_num_bufs; i++)
    {
        UWORD32 sz = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        if(sz == 0) sz = 1;
        outBuf->u4_min_out_buf_size[i] = sz;
        outBuf->pu1_bufs[i] = (UWORD8 *) malloc(sz);
    }
}

static void freeBuf(ivd_out_bufdesc_t *outBuf)
{
    for(UWORD32 i = 0; i < outBuf->u4_num_bufs; i++)
    {
        free(outBuf->pu1_bufs[i]);
        outBuf->pu1_bufs[i] = nullptr;
    }
    outBuf->u4_num_bufs = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < OFFSET_MAX) return 0;

    /* carve config bytes exactly like the reference harness header region */
    UWORD32 colorIdx = data[OFFSET_COLOR_FORMAT] %
                       (sizeof(kColorFormats) / sizeof(kColorFormats[0]));
    UWORD32 numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    UWORD32 tgtLayer = data[OFFSET_TGT_LAYER] % 2;
    (void) colorIdx;

    iv_obj_t *codec = createCodec();
    if(!codec) return 0;

    setCores(codec, numCores);
    setTgtLayer(codec, tgtLayer);

    /* Drive the frame-decode path directly (the route that reaches
     * isvcd_parse_decode_slice_ext_nal -> isvcd_parse_epslice ->
     * isvcd_parse_inter_slice_data_cabac_enh_lyr ->
     * isvcd_decode_recon_tfr_nmb_non_base_lyr -> motion compensation). */
    setParams(codec, IVD_DECODE_FRAME);

    ivd_out_bufdesc_t outBuf;
    memset(&outBuf, 0, sizeof(outBuf));
    getBufInfoAndAlloc(codec, &outBuf);

    /* The PoC bytes-to-API mapping: pass (data, size) straight through as the
     * stream buffer, same as the reference harness decodeFrame. */
    const uint8_t *p = data;
    size_t remaining = size;
    size_t ts = 0;

    int calls = 0;
    const int kMaxCalls = 128;

    while(remaining > 0 && calls < kMaxCalls)
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = ts;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) p;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        if(outBuf.u4_num_bufs > 0)
        {
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;
        }

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        (void) ret;

        /* On resolution change, reset and re-feed (exercises the free/realloc
         * path that the UAF's freed memory came from). */
        if(IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
        {
            isvcd_ctl_reset_ip_t rip{};
            isvcd_ctl_reset_op_t rop{};
            rip.e_cmd = IVD_CMD_VIDEO_CTL;
            rip.e_sub_cmd = IVD_CMD_CTL_RESET;
            rip.u4_size = sizeof(rip);
            rop.u4_size = sizeof(rop);
            isvcd_api_function(codec, (void *) &rip, (void *) &rop);
            setCores(codec, numCores);
            setTgtLayer(codec, tgtLayer);
            setParams(codec, IVD_DECODE_FRAME);
            continue;
        }

        UWORD32 consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if(consumed == 0) consumed = 4;
        if(consumed > remaining) consumed = (UWORD32) remaining;

        p += consumed;
        remaining -= consumed;
        ts++;
        calls++;
    }

    freeBuf(&outBuf);
    deleteCodec(codec);
    return 0;
}