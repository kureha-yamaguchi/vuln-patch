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

/* Byte offsets into the fuzzed input, matching the reference harness layout. */
enum
{
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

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

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

static const IVD_ARCH_T kArches[] = {ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

/* -------- creation -------- */
static iv_obj_t *create_codec(IV_COLOR_FORMAT_T colorFormat)
{
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    iv_obj_t *codec = NULL;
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
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
}

/* -------- control calls (NEW ROUTE: exercises isvcd_ctl / reset path) -------- */
static void set_num_cores(iv_obj_t *codec, UWORD32 numCores)
{
    isvcd_set_num_cores_ip_t ip{};
    isvcd_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_set_num_cores_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void set_architecture(iv_obj_t *codec, IVD_ARCH_T arch)
{
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    (void) ip;
    (void) op;

    isvcd_set_arch_ip_t a_ip{};
    isvcd_set_arch_op_t a_op{};
    a_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    a_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
    a_ip.u4_arch = arch;
    a_ip.u4_soc = SOC_GENERIC;
    a_ip.u4_size = sizeof(isvcd_set_arch_ip_t);
    a_op.u4_size = sizeof(isvcd_set_arch_op_t);
    ivd_api_function(codec, (void *) &a_ip, (void *) &a_op);
}

static void set_target_layer(iv_obj_t *codec, UWORD8 tgtLayer)
{
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = tgtLayer;
    ip.u1_tgt_quality_id = 0;
    ip.u1_tgt_temp_id = tgtLayer;
    ip.u1_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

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

/* -------- output buffer allocation -------- */
static void alloc_out_bufs(ivd_out_bufdesc_t *out, uint32_t width, uint32_t height)
{
    UWORD32 sizes[3] = {0, 0, 0};
    UWORD32 num = 3;
    sizes[0] = width * height;
    sizes[1] = (width * height) >> 2;
    sizes[2] = (width * height) >> 2;
    out->u4_num_bufs = num;
    for(UWORD32 i = 0; i < num; i++)
    {
        out->u4_min_out_buf_size[i] = sizes[i] ? sizes[i] : 1;
        out->pu1_bufs[i] = (UWORD8 *) malloc(out->u4_min_out_buf_size[i]);
    }
}

static void free_out_bufs(ivd_out_bufdesc_t *out)
{
    for(UWORD32 i = 0; i < out->u4_num_bufs; i++)
    {
        free(out->pu1_bufs[i]);
        out->pu1_bufs[i] = NULL;
    }
    out->u4_num_bufs = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < OFFSET_MAX)
    {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch =
        kArches[data[OFFSET_ARCH] % (sizeof(kArches) / sizeof(kArches[0]))];
    UWORD8 tgtLayer = (UWORD8) (data[OFFSET_TGT_LAYER] % 3);

    iv_obj_t *codec = create_codec(colorFormat);
    if(!codec)
    {
        return 0;
    }

    /* NEW ROUTE: drive several control entry points before decoding —
     * set_target_layer / set_architecture / set_num_cores exercise isvcd_ctl
     * and the reset/realloc paths named in the allocation stack of the UAF. */
    set_num_cores(codec, (UWORD32) numCores);
    set_architecture(codec, arch);
    set_target_layer(codec, tgtLayer);

    ivd_out_bufdesc_t out{};
    memset(&out, 0, sizeof(out));

    uint32_t width = 0, height = 0;

    /* Feed PoC bytes to the decode API exactly like the reference harness:
     * the whole (data,size) buffer, no prefix consumed, no re-encoding. */
    const int kMaxDecodeCalls = 100;
    size_t offset = 0;
    int numCalls = 0;

    while(offset < size && numCalls < kMaxDecodeCalls)
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) (data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);

        if(out.u4_num_bufs != 0)
        {
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out;
        }
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        if(IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
        {
            /* reset and re-feed the same data — exercises the reset path in
             * the UAF allocation stack (isvcd_reset -> isvcd_init_decoder). */
            isvcd_ctl_reset_ip_t r_ip{};
            isvcd_ctl_reset_op_t r_op{};
            r_ip.e_cmd = IVD_CMD_VIDEO_CTL;
            r_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
            r_ip.u4_size = sizeof(isvcd_ctl_reset_ip_t);
            r_op.u4_size = sizeof(isvcd_ctl_reset_op_t);
            ivd_api_function(codec, (void *) &r_ip, (void *) &r_op);

            set_num_cores(codec, (UWORD32) numCores);
            set_target_layer(codec, tgtLayer);
            continue;
        }

        size_t consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if(consumed == 0) consumed = 4;

        uint32_t pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        uint32_t ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if(pw && ph && (pw != width || ph != height))
        {
            width = std::min(pw, (uint32_t) 1920);
            height = std::min(ph, (uint32_t) 1088);
            free_out_bufs(&out);
            alloc_out_bufs(&out, width, height);
            /* re-feed same chunk now that buffers exist */
            continue;
        }

        (void) ret;
        offset += consumed;
        numCalls++;
    }

    free_out_bufs(&out);
    delete_codec(codec);
    return 0;
}