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

/* -------- aligned alloc callbacks required by create -------- */
static void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void fuzz_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/* -------- codec lifecycle helpers (direct API calls) -------- */
static iv_obj_t *create_codec(IV_COLOR_FORMAT_T color_format) {
    iv_obj_t *codec = NULL;
    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = color_format;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    if (IV_SUCCESS != ivd_api_function(NULL, &create_ip, &create_op)) {
        return NULL;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    return codec;
}

static void delete_codec(iv_obj_t *codec) {
    isvcd_delete_ip_t del_ip;
    isvcd_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, &del_ip, &del_op);
}

static void set_cores(iv_obj_t *codec, UWORD32 num_cores) {
    isvcd_ctl_set_num_cores_ip_t ip;
    isvcd_ctl_set_num_cores_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = num_cores;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, &ip, &op);
}

static void set_arch(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_processor_ip_t ip;
    isvcd_ctl_set_processor_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, &ip, &op);
}

static void set_tgt_layer(iv_obj_t *codec, UWORD32 tgt_layer) {
    isvcd_set_target_layer_ip_t ip;
    isvcd_set_target_layer_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = (UWORD8) tgt_layer;
    ip.u1_tgt_quality_id = 15;
    ip.u1_tgt_temp_id = 7;
    ip.u1_tgt_priority_id = 63;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, &ip, &op);
}

/* The sibling route: an explicit VIDEO_CTL reset between decode calls.
 * This is the isvcd_ctl -> isvcd_reset -> isvcd_init_decoder ->
 * isvcd_free_dynamic_bufs chain from the allocation/free stack of the
 * original crash report. */
static void reset_codec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip;
    ivd_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, &ip, &op);
}

static void set_decode_mode(iv_obj_t *codec, UWORD32 header_only) {
    ivd_ctl_set_config_ip_t ip;
    ivd_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = header_only ? IVD_DECODE_HEADER : IVD_DECODE_FRAME;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, &ip, &op);
}

/* Output buffer handling (minimal; sized generously). */
struct OutBufs {
    ivd_out_bufdesc_t desc;
    UWORD8 *bufs[3];
    OutBufs() { memset(this, 0, sizeof(*this)); }
    ~OutBufs() {
        for (int i = 0; i < 3; i++) free(bufs[i]);
    }
    void alloc(UWORD32 wd, UWORD32 ht) {
        if (wd == 0) wd = 320;
        if (ht == 0) ht = 240;
        wd = std::min(wd, (UWORD32) 2048);
        ht = std::min(ht, (UWORD32) 2048);
        UWORD32 ysz = wd * ht;
        UWORD32 csz = (wd * ht) / 4 + 16;
        for (int i = 0; i < 3; i++) free(bufs[i]);
        bufs[0] = (UWORD8 *) malloc(ysz + 64);
        bufs[1] = (UWORD8 *) malloc(csz + 64);
        bufs[2] = (UWORD8 *) malloc(csz + 64);
        desc.u4_num_bufs = 3;
        desc.pu1_bufs[0] = bufs[0];
        desc.pu1_bufs[1] = bufs[1];
        desc.pu1_bufs[2] = bufs[2];
        desc.u4_min_out_buf_size[0] = ysz;
        desc.u4_min_out_buf_size[1] = csz;
        desc.u4_min_out_buf_size[2] = csz;
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /* Carve controlling fields from the first bytes. We give the fuzzer the
     * whole range on the reset cadence (which is the knob driving the
     * reset-vs-stale-pointer root cause) and on tgt-layer/arch (which select
     * the SSSE3 MC path and the enhancement layer). The remainder (same bytes
     * used for the PoC anchor) is fed to the decode API verbatim, no re-encode. */
    uint8_t b_color   = data[0];
    uint8_t b_cores   = data[1];
    uint8_t b_arch    = data[2];
    uint8_t b_tgt     = data[3];
    uint8_t b_resetmask = data[4];  /* which decode iterations get a reset before them */
    uint8_t b_hdrfirst  = data[5];  /* optionally run a header pass before frame decode */
    /* payload: the whole buffer (anchor for the PoC; API wants raw annex-B) */
    const uint8_t *payload = data;
    size_t payload_size = size;

    const IV_COLOR_FORMAT_T color_formats[] = {
        IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};
    const IVD_ARCH_T archs[] = {
        ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42,
        ARCH_ARM_NONEON, ARCH_ARMV8_GENERIC};

    IV_COLOR_FORMAT_T color_format = color_formats[b_color % 3];
    UWORD32 num_cores = (b_cores % 4) + 1;
    IVD_ARCH_T arch = archs[b_arch % 5];
    UWORD32 tgt_layer = b_tgt % 3;

    iv_obj_t *codec = create_codec(color_format);
    if (!codec) return 0;

    set_arch(codec, arch);
    set_cores(codec, num_cores);
    set_tgt_layer(codec, tgt_layer);

    OutBufs out;
    out.alloc(0, 0);

    UWORD32 cur_wd = 0, cur_ht = 0;

    /* Optional header-only pass first, exercising a mode the anchor set
     * does not drive before frame decode. */
    if (b_hdrfirst & 1) {
        set_decode_mode(codec, 1);
        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));
        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) payload;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) payload_size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);
        ivd_api_function(codec, &dec_ip, &dec_op);
        set_decode_mode(codec, 0);
    }

    /* Main decode loop. Before selected iterations we issue a VIDEO_CTL reset,
     * which frees the decoder's dynamic buffers (isvcd_free_dynamic_bufs) while
     * downstream slice/MC state may still reference them. Then we feed the SAME
     * bytes back in to drive isvcd_video_decode -> isvcd_parse_nal_unit ->
     * isvcd_parse_decode_slice_ext_nal -> isvcd_parse_epslice ->
     * isvcd_parse_inter_slice_data_cabac_enh_lyr ->
     * isvcd_decode_recon_tfr_nmb_non_base_lyr -> ih264d_motion_compensate_mp
     * (H1) over possibly-stale buffers. */
    const int kMaxIters = 8;
    for (int iter = 0; iter < kMaxIters; iter++) {
        if (b_resetmask & (1u << iter)) {
            reset_codec(codec);
            /* Re-establish options the reset may have cleared. */
            set_tgt_layer(codec, tgt_layer);
            set_decode_mode(codec, 0);
        }

        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = iter;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) payload;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) payload_size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out.desc;
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, &dec_ip, &dec_op);

        UWORD32 ec = dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF;
        UWORD32 pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        UWORD32 ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;

        /* On a resolution change the reference harness resets and replays the
         * same data — do exactly that here (re-entrant reset during the same
         * data drive, which is the reset-realloc-then-reuse origin). */
        if (ec == IVD_RES_CHANGED) {
            reset_codec(codec);
            set_tgt_layer(codec, tgt_layer);
            set_decode_mode(codec, 0);
            if (pw && ph && (pw != cur_wd || ph != cur_ht)) {
                cur_wd = pw;
                cur_ht = ph;
                out.alloc(cur_wd, cur_ht);
            }
            /* replay */
            isvcd_video_decode_ip_t ip2;
            isvcd_video_decode_op_t op2;
            memset(&ip2, 0, sizeof(ip2));
            memset(&op2, 0, sizeof(op2));
            ip2.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
            ip2.s_ivd_video_decode_ip_t.u4_ts = iter;
            ip2.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) payload;
            ip2.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) payload_size;
            ip2.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
            ip2.s_ivd_video_decode_ip_t.s_out_buffer = out.desc;
            op2.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);
            ivd_api_function(codec, &ip2, &op2);
            continue;
        }

        if (pw && ph && (pw != cur_wd || ph != cur_ht)) {
            cur_wd = pw;
            cur_ht = ph;
            out.alloc(cur_wd, cur_ht);
        }

        (void) ret;
        /* If nothing was consumed and no picture is being produced, the stream
         * is exhausted; stop looping to keep execs/sec high. */
        if (dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed == 0 &&
            pw == 0 && ph == 0) {
            /* still allow one more reset-driven attempt if mask asks */
            if (!(b_resetmask >> (iter + 1))) break;
        }
    }

    delete_codec(codec);
    return 0;
}