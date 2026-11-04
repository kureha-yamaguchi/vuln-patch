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

const IV_COLOR_FORMAT_T supportedColorFormats[] = {IV_YUV_420P,   IV_YUV_420SP_UV, IV_YUV_420SP_VU,
                                                   IV_YUV_422ILE, IV_RGB_565,      IV_RGBA_8888};

enum
{
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    /* Should be the last entry */
    OFFSET_MAX,
};

const static int kSupportedColorFormats = NELEMENTS(supportedColorFormats);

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

/* ------------------------------------------------------------------ */
/* Minimal driver that mirrors the reference harness byte mapping.    */
/* ------------------------------------------------------------------ */

class Codec
{
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    void createCodec();
    void deleteCodec();
    void setCores();
    void setParams(IVD_VIDEO_DECODE_MODE_T mode);
    void setArchitecture(IVD_ARCH_T arch);
    void setTgtLayer(size_t tgtLayer);
    void allocFrame();
    void freeFrame();
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed);

   private:
    IV_COLOR_FORMAT_T mColorFormat;
    size_t mNumCores;
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth;
    uint32_t mHeight;
};

Codec::Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores)
{
    mColorFormat = colorFormat;
    mNumCores = numCores;
    mCodec = nullptr;
    mWidth = 0;
    mHeight = 0;
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

Codec::~Codec() {}

void Codec::createCodec()
{
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    isvcd_api_function(nullptr, &create_ip, &create_op);
    mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if(mCodec)
    {
        mCodec->pv_fxns = (void *) &isvcd_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
    }
}

void Codec::deleteCodec()
{
    if(!mCodec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};

    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);

    isvcd_api_function(mCodec, &delete_ip, &delete_op);
    mCodec = nullptr;
}

void Codec::setCores()
{
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = (UWORD32) mNumCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    isvcd_api_function(mCodec, &ip, &op);
}

void Codec::setArchitecture(IVD_ARCH_T arch)
{
    isvcd_ctl_set_processor_ip_t ip{};
    isvcd_ctl_set_processor_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);

    isvcd_api_function(mCodec, &ip, &op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode)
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

    isvcd_api_function(mCodec, &ip, &op);
}

void Codec::setTgtLayer(size_t tgtLayer)
{
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = (UWORD8) tgtLayer;
    ip.u1_tgt_quality_id = (UWORD8) -1;
    ip.u1_tgt_temp_id = (UWORD8) -1;
    ip.u1_tgt_priority_id = (UWORD8) -1;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);

    isvcd_api_function(mCodec, &ip, &op);
}

void Codec::allocFrame()
{
    freeFrame();

    ivd_ctl_getbufinfo_ip_t ip{};
    ivd_ctl_getbufinfo_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.u4_size = sizeof(ivd_ctl_getbufinfo_ip_t);
    op.u4_size = sizeof(ivd_ctl_getbufinfo_op_t);

    if(IV_SUCCESS != isvcd_api_function(mCodec, &ip, &op))
    {
        return;
    }

    mOutBufHandle.u4_num_bufs = op.u4_min_num_out_bufs;
    if(mOutBufHandle.u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
    {
        mOutBufHandle.u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
    }
    for(uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++)
    {
        mOutBufHandle.u4_min_out_buf_size[i] = op.u4_min_out_buf_size[i];
        if(op.u4_min_out_buf_size[i] > 0)
        {
            mOutBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(op.u4_min_out_buf_size[i]);
        }
    }
}

void Codec::freeFrame()
{
    for(uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++)
    {
        if(mOutBufHandle.pu1_bufs[i])
        {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed)
{
    IV_API_CALL_STATUS_T ret;
    ivd_video_decode_ip_t dec_ip{};
    ivd_video_decode_op_t dec_op{};

    dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.u4_ts = 0;
    dec_ip.pv_stream_buffer = (void *) data;
    dec_ip.u4_num_Bytes = size;
    dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
    dec_ip.s_out_buffer = mOutBufHandle;

    dec_op.u4_size = sizeof(ivd_video_decode_op_t);

    ret = isvcd_api_function(mCodec, &dec_ip, &dec_op);

    if(IVD_RES_CHANGED == (dec_op.u4_error_code & 0xFF))
    {
        /* reset + feed again */
        ivd_ctl_reset_ip_t rip{};
        ivd_ctl_reset_op_t rop{};
        rip.e_cmd = IVD_CMD_VIDEO_CTL;
        rip.e_sub_cmd = IVD_CMD_CTL_RESET;
        rip.u4_size = sizeof(ivd_ctl_reset_ip_t);
        rop.u4_size = sizeof(ivd_ctl_reset_op_t);
        isvcd_api_function(mCodec, &rip, &rop);

        ret = isvcd_api_function(mCodec, &dec_ip, &dec_op);
    }

    *bytesConsumed = dec_op.u4_num_bytes_consumed;
    if(!*bytesConsumed) *bytesConsumed = 4;

    if(dec_op.u4_pic_wd && dec_op.u4_pic_ht &&
       (mWidth != dec_op.u4_pic_wd || mHeight != dec_op.u4_pic_ht))
    {
        mWidth = std::min(dec_op.u4_pic_wd, (UWORD32) 10240);
        mHeight = std::min(dec_op.u4_pic_ht, (UWORD32) 10240);
        allocFrame();
    }

    return ret;
}

/* ------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < OFFSET_MAX)
    {
        return 0;
    }

    /* Carve config bytes exactly like the reference harness. */
    IV_COLOR_FORMAT_T colorFormat =
        supportedColorFormats[data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    size_t tgtLayer = data[OFFSET_TGT_LAYER] % 2;

    Codec codec(colorFormat, numCores);
    codec.createCodec();

    codec.setArchitecture(ARCH_X86_SSSE3);
    codec.setCores();

    /* Explore: drive decode-mode decode (full picture) to push the parsed
     * SVC enhancement-layer slice state all the way into motion compensation
     * where the UAF manifests. */
    codec.setParams(IVD_DECODE_FRAME);
    codec.setTgtLayer(tgtLayer);

    size_t bytesConsumed;
    const uint8_t *buf = data;
    size_t remaining = size;

    /* Feed the whole buffer through repeated decode calls, as the reference
     * harness does, so the recorded PoC bytes land on the API verbatim. */
    int iter = 0;
    while(remaining > 0 && iter < 128)
    {
        IV_API_CALL_STATUS_T ret = codec.decodeFrame(buf, remaining, &bytesConsumed);
        (void) ret;
        if(bytesConsumed == 0) bytesConsumed = 4;
        if(bytesConsumed > remaining) bytesConsumed = remaining;
        buf += bytesConsumed;
        remaining -= bytesConsumed;
        iter++;
    }

    codec.freeFrame();
    codec.deleteCodec();
    return 0;
}