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

/* Use the SVC public API that is actually linked into this target. */
#define ivd_api_function isvcd_api_function

namespace {

void *aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

void aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/* Minimal decoder wrapper: create, configure, decode, and importantly issue
 * an IVD_CMD_VIDEO_CTL reset interleaved with decodes to exercise the
 * reset-frees-dynamic-bufs vs. stale-pred-pointer root cause. */
class Dec {
   public:
    Dec() : mCodec(nullptr), mWidth(0), mHeight(0) {
        memset(&mOutBuf, 0, sizeof(mOutBuf));
    }

    ~Dec() {
        if (mCodec) {
            ivd_delete_ip_t del_ip{};
            ivd_delete_op_t del_op{};
            del_ip.e_cmd = IVD_CMD_DELETE;
            del_ip.u4_size = sizeof(del_ip);
            del_op.u4_size = sizeof(del_op);
            ivd_api_function(mCodec, &del_ip, &del_op);
            mCodec = nullptr;
        }
        freeFrame();
    }

    bool create() {
        isvcd_create_ip_t create_ip{};
        isvcd_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(nullptr, &create_ip, &create_op);
        if (ret != IV_SUCCESS) return false;
        mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
        return mCodec != nullptr;
    }

    void setCores(UWORD32 numCores) {
        isvcd_ctl_set_num_cores_ip_t ip{};
        isvcd_ctl_set_num_cores_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = numCores;
        ip.u4_size = sizeof(ip);
        op.u4_size = sizeof(op);
        ivd_api_function(mCodec, &ip, &op);
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
        isvcd_ctl_set_config_ip_t ip{};
        isvcd_ctl_set_config_op_t op{};
        ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
        ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.s_ivd_ctl_set_config_ip_t.u4_size =
            sizeof(isvcd_ctl_set_config_ip_t);
        op.s_ivd_ctl_set_config_op_t.u4_size =
            sizeof(isvcd_ctl_set_config_op_t);
        ivd_api_function(mCodec, &ip, &op);
    }

    /* THE NEW ROUTE: explicit reset control command. This drives
     * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> free dynamic bufs,
     * which is the exact free site in the crash report. No accepted harness
     * calls this. */
    void reset() {
        isvcd_ctl_reset_ip_t ip{};
        isvcd_ctl_reset_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        ip.u4_size = sizeof(ip);
        op.u4_size = sizeof(op);
        ivd_api_function(mCodec, &ip, &op);
    }

    void setDegrade(UWORD32 type, UWORD32 pics) {
        isvcd_ctl_degrade_ip_t ip{};
        isvcd_ctl_degrade_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_DEGRADE;
        ip.i4_degrade_type = (WORD32) type;
        ip.i4_nondegrade_interval = 4;
        ip.i4_degrade_pics = (WORD32) pics;
        ip.u4_size = sizeof(ip);
        op.u4_size = sizeof(op);
        ivd_api_function(mCodec, &ip, &op);
    }

    void allocFrame() {
        freeFrame();
        UWORD32 w = mWidth ? mWidth : 1920;
        UWORD32 h = mHeight ? mHeight : 1088;
        /* clamp */
        if (w > 10240) w = 10240;
        if (h > 10240) h = 10240;
        UWORD32 sizes[3];
        UWORD32 num = 3;
        sizes[0] = w * h;
        sizes[1] = (w * h) >> 2;
        sizes[2] = (w * h) >> 2;

        mOutBuf.u4_num_bufs = num;
        for (UWORD32 i = 0; i < num; i++) {
            mOutBuf.u4_min_out_buf_size[i] = sizes[i];
            mOutBuf.pu1_bufs[i] = (UWORD8 *) malloc(sizes[i] ? sizes[i] : 1);
        }
    }

    void freeFrame() {
        for (UWORD32 i = 0; i < IVD_VIDDEC_MAX_IO_BUFFERS; i++) {
            if (mOutBuf.pu1_bufs[i]) {
                free(mOutBuf.pu1_bufs[i]);
                mOutBuf.pu1_bufs[i] = nullptr;
            }
        }
        memset(&mOutBuf, 0, sizeof(mOutBuf));
    }

    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *consumed) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBuf;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret = ivd_api_function(mCodec, &dec_ip, &dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF;
        if (IVD_RES_CHANGED == err) {
            reset();
            ret = ivd_api_function(mCodec, &dec_ip, &dec_op);
        }

        *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (!*consumed) *consumed = 4;

        UWORD32 pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        UWORD32 ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (mWidth != pw || mHeight != ph)) {
            mWidth = std::min(pw, (UWORD32) 10240);
            mHeight = std::min(ph, (UWORD32) 10240);
            allocFrame();
        }
        return ret;
    }

   private:
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBuf;
    UWORD32 mWidth;
    UWORD32 mHeight;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Header bytes used as config knobs, mirroring the reference harness
     * mapping so the recorded PoC remains a valid seed. */
    enum {
        OFF_COLOR = 6,
        OFF_CORES = 7,
        OFF_ARCH = 8,
        OFF_RESET = 9,
        OFF_MAX = 10,
    };
    if (size < OFF_MAX) return 0;

    const uint8_t *stream = data;  /* feed full buffer as-is (anchor) */
    size_t stream_size = size;

    UWORD32 numCores = (data[OFF_CORES] % 4) + 1;
    /* reset_period: carve from fuzz bytes, give full range (0..255). When 0,
     * reset every frame; this is the controlling knob for the root-cause race
     * between IVD_CMD_VIDEO_CTL reset and reuse of stale pred buffers. */
    uint8_t reset_period = data[OFF_RESET];

    Dec dec;
    if (!dec.create()) return 0;

    dec.setCores(numCores);
    dec.setParams(IVD_DECODE_FRAME);
    dec.allocFrame();

    /* Interleave a reset BEFORE the first decode so the fixed build runs the
     * whole path; on the vulnerable build the stale-pointer reuse during MC
     * is reached as the decode proceeds onto freed dynamic buffers. */
    dec.reset();
    dec.setParams(IVD_DECODE_FRAME);

    const int kMaxCalls = 128;
    size_t off = 0;
    int call = 0;
    uint8_t ticker = 0;

    while (off < stream_size && call < kMaxCalls) {
        size_t consumed = 0;
        dec.decodeFrame(stream + off, stream_size - off, &consumed);
        if (consumed == 0) consumed = 4;
        off += consumed;
        call++;

        /* Periodically issue the reset control command mid-decode, which is
         * the exact free site (isvcd_ctl -> isvcd_reset ->
         * isvcd_init_decoder -> isvcd_free_dynamic_bufs) named in the crash
         * allocation stack. */
        ticker++;
        if (reset_period == 0 || (ticker % (uint8_t)(reset_period + 1)) == 0) {
            dec.reset();
            dec.setParams(IVD_DECODE_FRAME);
            /* re-feed the same bytes after reset to re-enter decode with the
             * freshly-reallocated geometry while downstream state may still
             * hold stale pred pointers */
        }
    }

    return 0;
}