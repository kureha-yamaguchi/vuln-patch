/*
 * Sibling-bug harness for ARVO root-cause analysis (H10):
 *   isvcd_parse_inter_slice_data_cabac_enh_lyr, address-overrun branch.
 *
 * Root cause: dynamic buffers (ref/pred) can be freed by an
 * IVD_CMD_VIDEO_CTL reset (isvcd_ctl -> isvcd_reset -> isvcd_init_decoder ->
 * isvcd_free_dynamic_bufs) while slice-decode state still points into them,
 * so motion compensation reads freed memory.
 *
 * Route taken here (distinct from the accepted anchor-only harness):
 *   - drive a full SVC decode through isvcd_api_function / IVD_CMD_VIDEO_DECODE
 *     (as the reference harness does, same bytes-to-API mapping), BUT
 *   - interleave an explicit IVD_CMD_VIDEO_CTL *reset* (isvcd_ctl) between
 *     chunked decode calls of the SAME input, so decode state that was built
 *     up before the reset is re-fed afterwards — exercising the reset-vs-stale
 *     assumption through a new call order and a new public entry point
 *     (isvcd_ctl, not previously driven as a mid-decode reset by this set).
 *   - The controlling fields (first_mb_in_slice / per-MB addressing) come
 *     straight from the fuzzer's mutation of the seeded PoC, since we pass the
 *     payload bytes verbatim to the decode API.
 *
 * The harness builds the codec once (static) and keeps per-input work small.
 */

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

static void *aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

namespace {

struct SvcCtx {
    iv_obj_t *codec = nullptr;
    ivd_out_bufdesc_t out_buf;
    bool ok = false;

    SvcCtx() { memset(&out_buf, 0, sizeof(out_buf)); }
};

static SvcCtx g_ctx;

static void setup_out_bufs(ivd_out_bufdesc_t *out_buf) {
    /* Generously sized output buffers; format set to 420P (3 planes). */
    const UWORD32 kW = 1920, kH = 1088;
    out_buf->u4_num_bufs = 3;
    out_buf->u4_min_out_buf_size[0] = kW * kH;
    out_buf->u4_min_out_buf_size[1] = (kW * kH) >> 2;
    out_buf->u4_min_out_buf_size[2] = (kW * kH) >> 2;
    for (int i = 0; i < 3; i++) {
        if (out_buf->pu1_bufs[i]) free(out_buf->pu1_bufs[i]);
        out_buf->pu1_bufs[i] =
            (UWORD8 *) malloc(out_buf->u4_min_out_buf_size[i]);
    }
}

static bool create_codec(SvcCtx *c) {
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(NULL, &create_ip, &create_op);
    if (ret != IV_SUCCESS) return false;
    c->codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (!c->codec) return false;
    c->codec->pv_fxns = (void *) &ivd_api_function;
    c->codec->u4_size = sizeof(iv_obj_t);
    return true;
}

static void set_num_cores(SvcCtx *c, UWORD32 cores) {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = cores;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    isvcd_api_function(c->codec, &ip, &op);
}

static void set_params(SvcCtx *c, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t ip{};
    isvcd_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ip);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(op);
    isvcd_api_function(c->codec, &ip, &op);
}

static void set_target_layer(SvcCtx *c, UWORD32 tgt) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = tgt & 0x3;
    ip.u1_tgt_quality_id = 0;
    ip.u1_tgt_temp_id = 0x7;
    ip.u1_tgt_priority_id = 0x3F;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    isvcd_api_function(c->codec, &ip, &op);
}

/* The NEW ROUTE: the public IVD_CMD_VIDEO_CTL reset ->
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs.
 * This is the exact free site named in the crash report's allocation stack. */
static void reset_codec(SvcCtx *c) {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    isvcd_api_function(c->codec, &ip, &op);
}

static void delete_codec(SvcCtx *c) {
    if (!c->codec) return;
    isvcd_delete_ip_t ip{};
    isvcd_delete_op_t op{};
    ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(c->codec, &ip, &op);
    c->codec = nullptr;
}

/* One decode call of a slice of input; keeps the reference harness's
 * bytes-to-API mapping (pv_stream_buffer = data, u4_num_Bytes = size). */
static IV_API_CALL_STATUS_T decode_chunk(SvcCtx *c, const uint8_t *data,
                                         size_t size, size_t *consumed) {
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = c->out_buf;
    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(c->codec, &dec_ip, &dec_op);
    *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (*consumed == 0) *consumed = size ? size : 4;
    return ret;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) return 0;

    /* First byte selects the reset-interleave strategy; keep the rest of the
     * payload intact as the bitstream so the seeded PoC stays valid.  We do
     * NOT re-encode: the stream bytes are passed verbatim to the decode API. */
    const uint8_t mode_byte = data[0];
    /* Carve a reset-boundary offset from the fuzz bytes without clamping the
     * controlling fields of the stream itself. */
    const uint8_t boundary_byte = data[1];

    /* Start the bitstream after our 2 control bytes.  This keeps the PoC's
     * header/slice structure reachable (the PoC remains a valid mutation of
     * the full payload). */
    const uint8_t *bs = data + 2;
    size_t bs_size = size - 2;

    if (!g_ctx.ok) {
        if (!create_codec(&g_ctx)) return 0;
        setup_out_bufs(&g_ctx.out_buf);
        set_num_cores(&g_ctx, 1);
        set_params(&g_ctx, IVD_DECODE_FRAME);
        set_target_layer(&g_ctx, 2);
        g_ctx.ok = true;
    }

    /* Decode in two chunks with an explicit reset between them to exercise the
     * reset-vs-stale-buffer assumption.  The split point is derived from the
     * fuzz bytes so the fuzzer can move the reset boundary into the middle of
     * a slice decode. */
    size_t split = 0;
    if (bs_size > 24) {
        split = 16 + (boundary_byte % (bs_size - 16));
    }

    /* Decode first part (builds up decoder/pred state). */
    size_t consumed = 0;
    const int kMaxCalls = 8;
    int calls = 0;

    if (split > 16) {
        size_t off = 0;
        while (off < split && calls < kMaxCalls) {
            size_t c = 0;
            decode_chunk(&g_ctx, bs + off, split - off, &c);
            if (c == 0) c = 4;
            off += c;
            calls++;
        }

        /* NEW ROUTE: reset here — frees dynamic buffers via the public CTL
         * path while prior decode state may still reference them.  Different
         * strategies to vary where/how the reset lands relative to decode. */
        switch (mode_byte & 0x3) {
            case 0:
                reset_codec(&g_ctx);
                break;
            case 1:
                /* reconfigure geometry then reset: forces realloc with a
                 * potentially different size. */
                set_params(&g_ctx, IVD_DECODE_FRAME);
                reset_codec(&g_ctx);
                break;
            case 2:
                set_target_layer(&g_ctx, mode_byte >> 4);
                reset_codec(&g_ctx);
                break;
            default:
                /* reset twice to stress repeated free/realloc. */
                reset_codec(&g_ctx);
                reset_codec(&g_ctx);
                break;
        }
    }

    /* Decode the remainder (or whole input) AFTER the reset — this re-feeds
     * slice data whose first_mb_in_slice / per-MB addressing come from the
     * fuzzer, driving isvcd_parse_inter_slice_data_cabac_enh_lyr's address
     * loop onto possibly-reallocated buffers. */
    {
        size_t off = split;
        if (off >= bs_size) off = 0;  /* if no split, decode whole stream */
        calls = 0;
        while (off < bs_size && calls < kMaxCalls) {
            size_t c = 0;
            decode_chunk(&g_ctx, bs + off, bs_size - off, &c);
            if (c == 0) c = 4;
            off += c;
            calls++;
        }
    }

    /* Keep the codec alive across inputs (library owns its internals); only
     * tear down occasionally to avoid unbounded resource growth while still
     * exercising create/delete on the same process. */
    static unsigned long s_counter = 0;
    if (((++s_counter) & 0x3F) == 0) {
        delete_codec(&g_ctx);
        g_ctx.ok = false;
        /* out_buf buffers are retained and reused on next create. */
    }

    return 0;
}