#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

/* This harness drives the NON-SVC (plain H.264) decoder path:
 *   ih264d_api_function -> ih264d_video_decode -> ... -> ih264d_motion_compensate_mp
 *     -> ih264_inter_pred_luma_vert_ssse3
 * exercising the reset-during-decode use-after-free (H7). We keep the
 * reference harness's byte-to-API mapping: the WHOLE (data,size) is handed
 * to the API as the stream buffer with no prefix consumed, so the recorded
 * PoC remains a valid seed. Around that anchor we exercise reset
 * (IVD_CMD_VIDEO_CTL -> ih264d_ctl -> reset -> free_dynamic_bufs) between and
 * within decode calls, the direct route to the stale-buffer dereference.
 */

#define ivd_api_function_avc ih264d_api_function

namespace {

void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

void fuzz_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

struct AvcDec {
    iv_obj_t *codec = nullptr;
    ivd_out_bufdesc_t out = {};
    uint8_t *bufs[3] = {nullptr, nullptr, nullptr};
    uint32_t width = 0;
    uint32_t height = 0;

    bool create() {
        ih264d_create_ip_t create_ip{};
        ih264d_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(nullptr, &create_ip, &create_op);
        if (ret != IV_SUCCESS) return false;
        codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
        if (!codec) return false;
        codec->pv_fxns = (void *)&ih264d_api_function;
        codec->u4_size = sizeof(iv_obj_t);
        return true;
    }

    void destroy() {
        if (!codec) return;
        ih264d_delete_ip_t del_ip{};
        ih264d_delete_op_t del_op{};
        del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        del_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
        del_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
        ih264d_api_function(codec, &del_ip, &del_op);
        codec = nullptr;
        freeFrame();
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
        ih264d_ctl_set_config_ip_t ip{};
        ih264d_ctl_set_config_op_t op{};
        ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
        ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.s_ivd_ctl_set_config_ip_t.u4_size =
            sizeof(ih264d_ctl_set_config_ip_t);
        op.s_ivd_ctl_set_config_op_t.u4_size =
            sizeof(ih264d_ctl_set_config_op_t);
        ih264d_api_function(codec, &ip, &op);
    }

    /* This is the FREE side of the UAF: IVD_CMD_VIDEO_CTL / reset ->
     * ih264d_free_dynamic_bufs. Issuing it between/within decode calls is
     * exactly the controlling action named in the root-cause statement. */
    void reset() {
        ih264d_ctl_reset_ip_t ip{};
        ih264d_ctl_reset_op_t op{};
        ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
        ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(ih264d_ctl_reset_ip_t);
        op.s_ivd_ctl_reset_op_t.u4_size = sizeof(ih264d_ctl_reset_op_t);
        ih264d_api_function(codec, &ip, &op);
    }

    void freeFrame() {
        for (int i = 0; i < 3; i++) {
            if (bufs[i]) {
                free(bufs[i]);
                bufs[i] = nullptr;
            }
        }
        memset(&out, 0, sizeof(out));
    }

    void allocFrame() {
        freeFrame();
        uint32_t w = width ? width : 1920;
        uint32_t h = height ? height : 1080;
        if (w > 10240) w = 10240;
        if (h > 10240) h = 10240;
        size_t ysize = (size_t)w * h;
        size_t csize = ysize / 4;
        out.u4_num_bufs = 3;
        out.u4_min_out_buf_size[0] = ysize;
        out.u4_min_out_buf_size[1] = csize;
        out.u4_min_out_buf_size[2] = csize;
        bufs[0] = (uint8_t *)malloc(ysize);
        bufs[1] = (uint8_t *)malloc(csize);
        bufs[2] = (uint8_t *)malloc(csize);
        out.pu1_bufs[0] = bufs[0];
        out.pu1_bufs[1] = bufs[1];
        out.pu1_bufs[2] = bufs[2];
    }

    /* Mirrors the reference harness decodeFrame byte-to-API mapping exactly:
     * whole (data,size) as stream buffer, no prefix consumed, no re-encoding.
     * On RES_CHANGED it resets and re-feeds the same data -- this is the
     * reset-then-reuse sequence the root cause depends on. */
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *consumed) {
        ih264d_video_decode_ip_t dec_ip{};
        ih264d_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(ih264d_video_decode_ip_t);
        if (!bufs[0]) allocFrame();
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(ih264d_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(codec, &dec_ip, &dec_op);

        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            reset();
            ret = ih264d_api_function(codec, &dec_ip, &dec_op);
        }

        *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (!*consumed) *consumed = 4;

        uint32_t pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        uint32_t ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (width != pw || height != ph)) {
            width = std::min(pw, 10240u);
            height = std::min(ph, 10240u);
            allocFrame();
        }
        return ret;
    }
};

const int kMaxDecodeCalls = 100;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    AvcDec dec;
    if (!dec.create()) {
        dec.destroy();
        return 0;
    }

    /* Carve a couple of control bytes from the HEAD of the input to steer the
     * exploration (decode mode + reset cadence), giving libFuzzer the whole
     * range of these fields. The STREAM fed to the API is still the full
     * (data,size) so the recorded PoC remains intact as a seed. */
    uint8_t ctl = data[0];

    /* Decode header first (header-only mode) then frame mode, like a real
     * client; this forces SPS/PPS parse which drives dynamic buffer alloc. */
    if (ctl & 0x01) {
        dec.setParams(IVD_DECODE_HEADER);
        size_t hc = 0;
        dec.decodeFrame(data, size, &hc);
    }
    dec.setParams(IVD_DECODE_FRAME);

    size_t offset = 0;
    int calls = 0;
    /* Reset cadence carved from the fuzz bytes: how many decode calls between
     * forced resets. A reset frees dynamic bufs; subsequent decode of the same
     * stream reuses the stale ps_pred->pu1_y_ref etc. -> the UAF route. */
    int reset_period = (ctl >> 1) & 0x07;  /* 0..7 */

    while (offset < size && calls < kMaxDecodeCalls) {
        size_t consumed = 0;
        dec.decodeFrame(data + offset, size - offset, &consumed);
        if (consumed == 0) consumed = 4;
        offset += consumed;
        calls++;

        /* Interleave resets WITHOUT re-seeding before the next decode call.
         * This drives decode state through a free/realloc boundary while the
         * downstream slice-decode path still holds buffer pointers. */
        if (reset_period && (calls % (reset_period + 1)) == 0) {
            dec.reset();
            /* Immediately re-feed from the start of the whole stream so the
             * freshly-freed/realloc'd geometry gets driven by a slice that
             * may still reference the prior allocation. */
            size_t rc = 0;
            dec.decodeFrame(data, size, &rc);
        }
    }

    /* A final reset-then-decode of the full PoC exercises the exact
     * ctl->reset->init_decoder->free_dynamic_bufs sequence from the crash
     * report's free stack, followed by a decode that reaches MC. */
    dec.reset();
    {
        size_t rc = 0;
        dec.decodeFrame(data, size, &rc);
    }

    dec.destroy();
    return 0;
}