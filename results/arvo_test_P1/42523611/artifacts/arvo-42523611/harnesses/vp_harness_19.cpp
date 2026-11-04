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

static iv_obj_t *createCodec()
{
    iv_obj_t *codec = NULL;
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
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

static void setNumCores(iv_obj_t *codec, UWORD32 numCores)
{
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode)
{
    isvcd_ctl_set_config_ip_t ip{};
    isvcd_ctl_set_config_op_t op{};

    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void resetCodec(iv_obj_t *codec)
{
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void getVersion(iv_obj_t *codec)
{
    isvcd_ctl_getversioninfo_ip_t ip{};
    isvcd_ctl_getversioninfo_op_t op{};
    UWORD8 au1_buf[512];
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_GETVERSION;
    ip.pv_version_buffer = au1_buf;
    ip.u4_version_buffer_size = sizeof(au1_buf);
    ip.u4_size = sizeof(isvcd_ctl_getversioninfo_ip_t);
    op.u4_size = sizeof(isvcd_ctl_getversioninfo_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if(!codec) return 0;

    /* Exploration: exercise control paths the reference harness drives
     * generically. getVersion + setNumCores + reset are public ctl commands
     * reached through isvcd_ctl, a sibling entry point.                      */
    getVersion(codec);
    setNumCores(codec, 1);

    /* Header-decode mode first to parse SPS/PPS/subset-SPS so the slice
     * data path (isvcd_parse_decode_slice_ext_nal ->
     * isvcd_parse_epslice -> isvcd_parse_inter_slice_data_cabac_enh_lyr ->
     * isvcd_decode_recon_tfr_nmb_non_base_lyr -> ih264d_motion_compensate_mp)
     * can be reached when we switch to full decode.                          */
    setParams(codec, IVD_DECODE_HEADER);

    ivd_out_bufdesc_t outBufHandle{};
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    uint32_t width = 0, height = 0;
    bool alloced = false;

    const int kMaxDecodeCalls = 100;
    int decodeCalls = 0;

    const uint8_t *bytes = data;
    size_t remaining = size;

    /* First pass: header decode */
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};
        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) bytes;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        if(dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
           dec_op.s_ivd_video_decode_op_t.u4_pic_ht)
        {
            width = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd, (UWORD32) 10240);
            height = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht, (UWORD32) 10240);
        }
    }

    /* Switch to full decode mode and feed the whole buffer repeatedly,
     * advancing by bytes consumed, exactly mirroring the reference harness's
     * byte-to-API mapping for the PoC.                                       */
    setParams(codec, IVD_DECODE_FRAME);

    while(remaining > 0 && decodeCalls < kMaxDecodeCalls)
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) bytes;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        /* Handle resolution change exactly like the reference harness:
         * reset codec and feed the same data again. This re-enters the
         * reset/free-dynamic-bufs path (isvcd_reset -> isvcd_init_decoder ->
         * isvcd_free_dynamic_bufs) which is the allocation/free site of the
         * known use-after-free, then re-decodes the same bytes.             */
        if(IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
        {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            ret = isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        size_t bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if(bytesConsumed == 0) bytesConsumed = 4;

        if(dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
           dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
           (width != dec_op.s_ivd_video_decode_op_t.u4_pic_wd ||
            height != dec_op.s_ivd_video_decode_op_t.u4_pic_ht))
        {
            width = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd, (UWORD32) 10240);
            height = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht, (UWORD32) 10240);
        }

        (void) alloced;
        (void) ret;

        if(bytesConsumed > remaining) bytesConsumed = remaining;
        bytes += bytesConsumed;
        remaining -= bytesConsumed;
        decodeCalls++;
    }

    deleteCodec(codec);
    return 0;
}