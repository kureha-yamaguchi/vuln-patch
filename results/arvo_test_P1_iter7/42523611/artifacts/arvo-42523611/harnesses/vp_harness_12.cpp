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

/* This harness is assigned H7: ih264d_video_decode (the non-SVC AVC path).
 *
 * We build a *plain AVC* decoder handle via ih264d_api_function and drive the
 * recorded PoC bytes straight into IVD_CMD_VIDEO_DECODE, exactly the way the
 * reference svc_dec_fuzzer passes (data,size) to the decode API (whole buffer,
 * no prefix, no re-encode). On top of that anchor we EXPLORE the root cause:
 * we interleave IVD_CMD_VIDEO_CTL reset commands between/within decode calls
 * (IVD_CMD_CTL_RESET) and re-feed the same stream, which is precisely the
 * reset-during-decode / stale-dynamic-buffer sequence (ih264d_free_dynamic_bufs
 * -> ih264d_motion_compensate_mp -> ih264_inter_pred_luma_vert_*) that the
 * crash report describes, but reached through the AVC entry point rather than
 * the SVC one.
 *
 * We carve a small control header from the FIRST bytes of the fuzz input to
 * decide reset cadence / cores / arch, but the decode payload passed to the
 * API is still the full (data,size) buffer so the seeded PoC is fed verbatim.
 */

#define ivd_api_function ih264d_api_function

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

static const IV_COLOR_FORMAT_T kColorFormat = IV_YUV_420P;

namespace {

class AvcCodec {
   public:
    AvcCodec() : mCodec(nullptr), mWidth(0), mHeight(0)
    {
        memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
    }

    ~AvcCodec()
    {
        freeFrame();
        deleteCodec();
    }

    bool create()
    {
        ih264d_create_ip_t create_ip{};
        ih264d_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = kColorFormat;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
        if(ret != IV_SUCCESS) return false;
        mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
        if(mCodec == nullptr) return false;
        mCodec->pv_fxns = (void *) &ivd_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
        return true;
    }

    void deleteCodec()
    {
        if(mCodec == nullptr) return;
        ih264d_delete_ip_t delete_ip{};
        ih264d_delete_op_t delete_op{};
        delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
        delete_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
        ih264d_api_function(mCodec, (void *) &delete_ip, (void *) &delete_op);
        mCodec = nullptr;
    }

    void setCores(size_t numCores)
    {
        ih264d_ctl_set_num_cores_ip_t ip{};
        ih264d_ctl_set_num_cores_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = numCores;
        ip.u4_size = sizeof(ih264d_ctl_set_num_cores_ip_t);
        op.u4_size = sizeof(ih264d_ctl_set_num_cores_op_t);
        ih264d_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void setArch(IVD_ARCH_T arch)
    {
        ih264d_ctl_set_processor_ip_t ip{};
        ih264d_ctl_set_processor_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
        ip.u4_arch = arch;
        ip.u4_soc = SOC_GENERIC;
        ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
        op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
        ih264d_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode)
    {
        ih264d_ctl_set_config_ip_t ip{};
        ih264d_ctl_set_config_op_t op{};
        ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
        ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
        op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
        ih264d_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    /* The root-cause lever: reset frees the dynamic buffers and reinits. */
    void resetCodec()
    {
        ih264d_ctl_reset_ip_t ip{};
        ih264d_ctl_reset_op_t op{};
        ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
        ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(ih264d_ctl_reset_ip_t);
        op.s_ivd_ctl_reset_op_t.u4_size = sizeof(ih264d_ctl_reset_op_t);
        ih264d_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void getConfig(uint32_t *pu4_wd, uint32_t *pu4_ht)
    {
        ih264d_ctl_getstatus_ip_t ip{};
        ih264d_ctl_getstatus_op_t op{};
        ip.s_ivd_ctl_getstatus_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_getstatus_ip_t.e_sub_cmd = IVD_CMD_CTL_GETPARAMS;
        ip.s_ivd_ctl_getstatus_ip_t.u4_size = sizeof(ih264d_ctl_getstatus_ip_t);
        op.s_ivd_ctl_getstatus_op_t.u4_size = sizeof(ih264d_ctl_getstatus_op_t);
        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(mCodec, (void *) &ip, (void *) &op);
        if(ret == IV_SUCCESS)
        {
            *pu4_wd = op.s_ivd_ctl_getstatus_op_t.u4_pic_wd;
            *pu4_ht = op.s_ivd_ctl_getstatus_op_t.u4_pic_ht;
        }
        else
        {
            *pu4_wd = 0;
            *pu4_ht = 0;
        }
    }

    void freeFrame()
    {
        for(int i = 0; i < 3; i++)
        {
            if(mOutBufHandle.pu1_bufs[i])
            {
                free(mOutBufHandle.pu1_bufs[i]);
                mOutBufHandle.pu1_bufs[i] = nullptr;
            }
        }
        memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
    }

    void allocFrame()
    {
        freeFrame();
        uint32_t wd = mWidth ? mWidth : 352;
        uint32_t ht = mHeight ? mHeight : 288;
        size_t sizeY = (size_t) wd * ht;
        size_t sizeUV = sizeY >> 2;

        switch(kColorFormat)
        {
            case IV_YUV_420SP_UV:
            case IV_YUV_420SP_VU:
                mOutBufHandle.u4_num_bufs = 2;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
                mOutBufHandle.u4_min_out_buf_size[1] = sizeUV << 1;
                break;
            case IV_YUV_420P:
            default:
                mOutBufHandle.u4_num_bufs = 3;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
                mOutBufHandle.u4_min_out_buf_size[1] = sizeUV;
                mOutBufHandle.u4_min_out_buf_size[2] = sizeUV;
                break;
        }
        for(uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++)
        {
            size_t s = mOutBufHandle.u4_min_out_buf_size[i];
            if(s == 0) s = 1;
            mOutBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(s);
        }
    }

    /* Mirrors the reference harness byte->API mapping: full (data,size)
     * handed to IVD_CMD_VIDEO_DECODE with no prefix / re-encoding. */
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *bytesConsumed)
    {
        ivd_video_decode_ip_t dec_ip{};
        ivd_video_decode_op_t dec_op{};

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = 0;
        dec_ip.pv_stream_buffer = (void *) data;
        dec_ip.u4_num_Bytes = size;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = mOutBufHandle;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);

        /* On resolution change: reset then feed the same data again. This is
         * the exact reset-during-decode flow that frees the dynamic buffers
         * and then re-runs MC — the root cause under analysis. */
        if(IVD_RES_CHANGED == (dec_op.u4_error_code & 0xFF))
        {
            resetCodec();
            ret = ih264d_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);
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

    iv_obj_t *handle() { return mCodec; }

   private:
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth;
    uint32_t mHeight;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Control header: carve a few bytes to steer exploration cadence, but
     * keep the WHOLE buffer as the decode payload so the recorded PoC is fed
     * verbatim (matching the reference harness byte->API mapping). */
    enum
    {
        OFF_NUM_CORES = 0,
        OFF_ARCH,
        OFF_RESET_CADENCE,
        OFF_REFEED,
        OFF_MIN,
    };
    if(size < OFF_MIN) return 0;

    const IVD_ARCH_T archs[] = {ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42,
                                ARCH_ARM_NONEON, ARCH_ARMV8_GENERIC};
    size_t numCores = (data[OFF_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch = archs[data[OFF_ARCH] % (sizeof(archs) / sizeof(archs[0]))];
    /* reset cadence: 0 => reset every call, N => reset every (N+1)-th call. */
    unsigned resetCadence = data[OFF_RESET_CADENCE];
    bool refeedSameBuf = (data[OFF_REFEED] & 1) != 0;

    AvcCodec codec;
    if(!codec.create()) return 0;

    codec.setArch(arch);
    codec.setCores(numCores);
    codec.setParams(IVD_DECODE_FRAME);

    /* The full buffer is the stream, exactly like the reference harness. */
    const uint8_t *stream = data;
    size_t streamSize = size;

    size_t offset = 0;
    const int kMaxDecodeCalls = 100;
    int calls = 0;

    while(offset < streamSize && calls < kMaxDecodeCalls)
    {
        size_t bytesConsumed = 0;
        codec.decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);

        if(bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        calls++;

        /* EXPLORE: inject a reset mid-stream so that subsequent decode calls
         * may run MC against freed/reallocated dynamic buffers (the sibling
         * of the recorded crash, reached through the AVC path). */
        if(resetCadence == 0 || (calls % (resetCadence + 1)) == 0)
        {
            codec.resetCodec();
            /* After a reset, re-apply config so decode keeps running. */
            codec.setParams(IVD_DECODE_FRAME);

            if(refeedSameBuf)
            {
                /* Re-feed from the head of the stream right after reset: this
                 * drives post-reset geometry against state that may still
                 * point into the just-freed buffers. */
                size_t bc2 = 0;
                codec.decodeFrame(stream, streamSize, &bc2);
                calls++;
            }
        }
    }

    /* One final full-buffer decode after all resets, to maximise the chance
     * of a stale-pointer dereference in motion compensation. */
    if(calls < kMaxDecodeCalls)
    {
        size_t bc = 0;
        codec.decodeFrame(stream, streamSize, &bc);
    }

    return 0;
}