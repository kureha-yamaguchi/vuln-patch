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

/* This harness is assigned H7: drive the PoC bytes through the SVC decode
 * entry point exactly as the reference harness does (so the recorded PoC
 * remains a valid seed), while ALSO issuing IVD_CMD_VIDEO_CTL resets around
 * the decode calls to exercise the reset-during-decode use-after-free root
 * cause along a path the fix may not have hardened. */

#define ivd_api_function isvcd_api_function

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void)ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

static iv_obj_t *g_codec = nullptr;
static ivd_out_bufdesc_t g_out_buf;
static uint32_t g_width = 0;
static uint32_t g_height = 0;

static void freeFrame() {
    for (int i = 0; i < (int)g_out_buf.u4_num_bufs; i++) {
        if (g_out_buf.pu1_bufs[i]) {
            free(g_out_buf.pu1_bufs[i]);
            g_out_buf.pu1_bufs[i] = nullptr;
        }
    }
    memset(&g_out_buf, 0, sizeof(g_out_buf));
}

static void allocFrame() {
    freeFrame();

    size_t sizeY = (size_t)g_width * g_height;
    size_t sizeUV = sizeY >> 2;
    if (sizeY == 0) {
        sizeY = 1;
        sizeUV = 1;
    }

    g_out_buf.u4_min_out_buf_size[0] = sizeY;
    g_out_buf.u4_min_out_buf_size[1] = sizeUV;
    g_out_buf.u4_min_out_buf_size[2] = sizeUV;
    g_out_buf.u4_num_bufs = 3;

    g_out_buf.pu1_bufs[0] = (UWORD8 *)malloc(sizeY);
    g_out_buf.pu1_bufs[1] = (UWORD8 *)malloc(sizeUV);
    g_out_buf.pu1_bufs[2] = (UWORD8 *)malloc(sizeUV);
}

static void createCodec() {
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

    g_codec = nullptr;
    isvcd_api_function(nullptr, (void *)&create_ip, (void *)&create_op);
    g_codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (g_codec) {
        g_codec->pv_fxns = (void *)&ivd_api_function;
        g_codec->u4_size = sizeof(iv_obj_t);
    }
}

static void deleteCodec() {
    if (!g_codec) return;
    ivd_delete_ip_t del_ip{};
    ivd_delete_op_t del_op{};
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(ivd_delete_ip_t);
    del_op.u4_size = sizeof(ivd_delete_op_t);
    isvcd_api_function(g_codec, (void *)&del_ip, (void *)&del_op);
    g_codec = nullptr;
}

static void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!g_codec) return;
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

    isvcd_api_function(g_codec, (void *)&ip, (void *)&op);
}

/* Issue an IVD_CMD_VIDEO_CTL reset: this is the command that drives
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs,
 * freeing the dynamic buffers while downstream state still points into them. */
static void resetCodec() {
    if (!g_codec) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    isvcd_api_function(g_codec, (void *)&ip, (void *)&op);
}

static IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                        size_t *bytesConsumed) {
    IV_API_CALL_STATUS_T ret;
    isvcd_video_decode_ip_t dec_ip_svc{};
    isvcd_video_decode_op_t dec_op_svc{};
    ivd_video_decode_ip_t *dec_ip = &dec_ip_svc.s_ivd_video_decode_ip_t;
    ivd_video_decode_op_t *dec_op = &dec_op_svc.s_ivd_video_decode_op_t;

    dec_ip->e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip->u4_ts = 0;
    dec_ip->pv_stream_buffer = (void *)data;
    dec_ip->u4_num_Bytes = size;
    dec_ip->u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip->s_out_buffer = g_out_buf;

    dec_op->u4_size = sizeof(isvcd_video_decode_op_t);

    ret = isvcd_api_function(g_codec, (void *)&dec_ip_svc, (void *)&dec_op_svc);

    if (IVD_RES_CHANGED == (dec_op->u4_error_code & 0xFF)) {
        resetCodec();
        ret = isvcd_api_function(g_codec, (void *)&dec_ip_svc, (void *)&dec_op_svc);
    }

    *bytesConsumed = dec_op->u4_num_bytes_consumed;
    if (!*bytesConsumed) *bytesConsumed = 4;

    if (dec_op->u4_pic_wd && dec_op->u4_pic_ht &&
        (g_width != dec_op->u4_pic_wd || g_height != dec_op->u4_pic_ht)) {
        g_width = std::min(dec_op->u4_pic_wd, (UWORD32)10240);
        g_height = std::min(dec_op->u4_pic_ht, (UWORD32)10240);
        allocFrame();
    }

    return ret;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    /* (Re)create the codec every input to keep each run self-contained. */
    createCodec();
    if (!g_codec) return 0;

    setParams(IVD_DECODE_FRAME);

    g_width = 0;
    g_height = 0;
    allocFrame();

    /* H7 exploration: carve a small control header for extra reset behaviour,
     * but feed the FULL (data, size) buffer to the decode API exactly as the
     * reference harness does so the recorded PoC remains a valid seed. */
    uint8_t resetMode = data[0];

    const uint8_t *stream = data;
    size_t streamSize = size;

    size_t bytesConsumed = 0;
    size_t offset = 0;
    int calls = 0;
    const int kMaxDecodeCalls = 100;

    while (offset < streamSize && calls < kMaxDecodeCalls) {
        bytesConsumed = 0;
        decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);

        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        calls++;

        /* Interleave resets between decode calls to drive the
         * free-dynamic-bufs-then-reuse root cause: a reset frees the
         * reference/prediction buffers while the next decode may still
         * carry state that points into them. */
        if (resetMode & 0x1) {
            resetCodec();
            setParams(IVD_DECODE_FRAME);
        }
    }

    /* A final reset + re-decode of the tail, to probe re-entrant reset use. */
    if ((resetMode & 0x2) && offset < streamSize) {
        resetCodec();
        setParams(IVD_DECODE_FRAME);
        bytesConsumed = 0;
        decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);
    }

    freeFrame();
    deleteCodec();
    return 0;
}