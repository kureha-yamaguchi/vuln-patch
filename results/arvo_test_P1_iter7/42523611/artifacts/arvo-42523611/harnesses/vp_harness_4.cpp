/******************************************************************************
 * H4 sibling harness for isvcd_parse_epslice (SVC EP slice ref-list reordering)
 *
 * Root cause under probe: a VIDEO_CTL reset frees the decoder's dynamic
 * (reference/prediction) buffers while downstream slice-decode state still
 * points into them, so motion compensation reads freed memory.
 *
 * This harness drives the real public SVC decode API (isvcd_api_function),
 * keeps the reference harness's exact bytes->API mapping for the main
 * stream buffer (pv_stream_buffer = data, u4_num_Bytes = size, no re-encoding),
 * and ANCHORS on the recorded PoC. It then EXPLORES around the anchor by
 * interleaving IVD_CMD_VIDEO_CTL reset commands (carved from the fuzz bytes)
 * between/within repeated VIDEO_DECODE calls, so the ref-list-reordering
 * branch of isvcd_parse_epslice can see DPB pointers that a prior reset freed.
 *****************************************************************************/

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

/* ---- aligned alloc hooks required by the decoder create call ---- */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/* ---- minimal codec wrapper, modeled on the reference harness ---- */
namespace {

struct SvcCodec {
    iv_obj_t *mCodec = nullptr;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth = 0;
    uint32_t mHeight = 0;

    SvcCodec() { memset(&mOutBufHandle, 0, sizeof(mOutBufHandle)); }

    bool create() {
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
            ivd_api_function(nullptr, &create_ip, &create_op);
        if (ret != IV_SUCCESS) return false;
        mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
        return mCodec != nullptr;
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
        isvcd_ctl_set_config_ip_t ctl_ip{};
        isvcd_ctl_set_config_op_t ctl_op{};
        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size =
            sizeof(isvcd_ctl_set_config_ip_t);
        ctl_op.s_ivd_ctl_set_config_op_t.u4_size =
            sizeof(isvcd_ctl_set_config_op_t);
        ivd_api_function(mCodec, &ctl_ip, &ctl_op);
    }

    /* The reset path: this is the CTL sub-command that eventually calls
     * isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs. */
    void reset() {
        ivd_ctl_reset_ip_t reset_ip{};
        ivd_ctl_reset_op_t reset_op{};
        reset_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        reset_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        reset_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
        reset_op.u4_size = sizeof(ivd_ctl_reset_op_t);
        ivd_api_function(mCodec, &reset_ip, &reset_op);
    }

    void allocFrame() {
        freeFrame();
        /* generous buffer sizing for YUV420P */
        uint32_t w = std::max<uint32_t>(mWidth, 16);
        uint32_t h = std::max<uint32_t>(mHeight, 16);
        size_t ySize = (size_t) w * h;
        mOutBufHandle.u4_num_bufs = 3;
        mOutBufHandle.u4_min_out_buf_size[0] = ySize;
        mOutBufHandle.u4_min_out_buf_size[1] = ySize / 4;
        mOutBufHandle.u4_min_out_buf_size[2] = ySize / 4;
        mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(ySize);
        mOutBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(ySize / 4 + 1);
        mOutBufHandle.pu1_bufs[2] = (UWORD8 *) malloc(ySize / 4 + 1);
    }

    void freeFrame() {
        for (int i = 0; i < 3; i++) {
            if (mOutBufHandle.pu1_bufs[i]) {
                free(mOutBufHandle.pu1_bufs[i]);
                mOutBufHandle.pu1_bufs[i] = nullptr;
            }
        }
        mOutBufHandle.u4_num_bufs = 0;
    }

    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *bytesConsumed, bool *resChanged) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret = ivd_api_function(mCodec, &dec_ip, &dec_op);

        *resChanged =
            (IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF));

        *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (!*bytesConsumed) *bytesConsumed = 4;

        uint32_t w = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        uint32_t h = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (w && h && (mWidth != w || mHeight != h)) {
            mWidth = std::min<uint32_t>(w, 2048);
            mHeight = std::min<uint32_t>(h, 2048);
            allocFrame();
        }
        return ret;
    }

    void destroy() {
        if (mCodec) {
            ivd_delete_ip_t del_ip{};
            ivd_delete_op_t del_op{};
            del_ip.e_cmd = IVD_CMD_DELETE;
            del_ip.u4_size = sizeof(ivd_delete_ip_t);
            del_op.u4_size = sizeof(ivd_delete_op_t);
            ivd_api_function(mCodec, &del_ip, &del_op);
            mCodec = nullptr;
        }
        freeFrame();
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /* -------- carve control bytes from the head of the fuzz input --------
     * These drive WHEN we issue the reset relative to decode calls, which is
     * the controlling field for the H4 root cause: a reset frees dynamic
     * buffers while slice-decode state (ref-list reordering branch in
     * isvcd_parse_epslice -> ps_ref_pic_buf_lx / ps_dpb_mgr) still points
     * into them. We leave the full range open to the fuzzer. */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* keep the rest as the real stream payload, unmodified (anchor mapping) */
    const uint8_t *stream = data + 2;
    size_t streamSize = size - 2;
    if (streamSize <= 16) return 0;

    SvcCodec codec;
    if (!codec.create()) {
        codec.destroy();
        return 0;
    }
    codec.setParams(IVD_DECODE_FRAME);

    /* Decode-loop with reset interleaving. The decoder owns its internal
     * dynamic buffers; we never free what it owns. We only feed the same
     * stream repeatedly and sprinkle VIDEO_CTL resets, so a slice parsed
     * after a reset can reach the EP-slice ref-list-reordering branch with
     * stale DPB/ref-pic pointers. */
    const uint8_t *cur = stream;
    size_t remaining = streamSize;

    const int kMaxCalls = 64;
    int calls = 0;

    /* Decide reset cadence from the control bytes (never clamped to "safe"). */
    unsigned reset_every = (ctrl0 & 0x07) + 1;   /* 1..8 decode calls */
    bool reset_before_first = (ctrl1 & 0x01) != 0;
    bool reset_mid = (ctrl1 & 0x02) != 0;

    if (reset_before_first) {
        /* Reset immediately after setParams but before any decode: frees the
         * freshly-initialised dynamic buffers, exercising the "stale after
         * reset" assumption from the very first slice. */
        codec.reset();
    }

    while (remaining > 16 && calls < kMaxCalls) {
        size_t consumed = 0;
        bool resChanged = false;

        IV_API_CALL_STATUS_T ret =
            codec.decodeFrame(cur, remaining, &consumed, &resChanged);

        if (resChanged) {
            /* Mirror the reference harness: on resolution change, reset and
             * re-feed the same data. This is exactly the reset+realloc path
             * that can dangle downstream pointers. */
            codec.reset();
            codec.decodeFrame(cur, remaining, &consumed, &resChanged);
        }

        /* Periodically issue an explicit reset between decode calls, so the
         * NEXT slice decode runs against freed/reallocated dynamic buffers. */
        calls++;
        if ((unsigned) calls % reset_every == 0) {
            codec.reset();
        }

        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = remaining;
        cur += consumed;
        remaining -= consumed;

        (void) ret;
    }

    /* One more reset + decode of whatever remains, to drive a reset that lands
     * inside/just before a final EP slice parse. */
    if (reset_mid && remaining > 16) {
        codec.reset();
        size_t consumed = 0;
        bool resChanged = false;
        codec.decodeFrame(cur, remaining, &consumed, &resChanged);
    }

    codec.destroy();
    return 0;
}