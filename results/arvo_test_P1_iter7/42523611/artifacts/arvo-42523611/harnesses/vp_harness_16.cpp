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

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/* Create an SVC decoder object. Returns NULL on failure. */
static iv_obj_t *create_codec() {
    ih264d_create_ip_t create_ip;
    ih264d_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) return NULL;
    return (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
}

static void delete_codec(iv_obj_t *codec) {
    if (!codec) return;
    ih264d_delete_ip_t del_ip;
    ih264d_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

/* Set the decode mode (header-only or full). */
static void set_params(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ih264d_ctl_set_config_ip_t ip;
    ih264d_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* Issue the reset control command. This is the root-cause mechanism:
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs. */
static void reset_codec(iv_obj_t *codec) {
    ih264d_ctl_reset_ip_t ip;
    ih264d_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(ih264d_ctl_reset_ip_t);
    op.s_ivd_ctl_reset_op_t.u4_size = sizeof(ih264d_ctl_reset_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void set_cores(iv_obj_t *codec, UWORD32 num_cores) {
    ih264d_ctl_set_num_cores_ip_t ip;
    ih264d_ctl_set_num_cores_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = num_cores;
    ip.u4_size = sizeof(ih264d_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(ih264d_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void set_arch(iv_obj_t *codec, IVD_ARCH_T arch) {
    ih264d_ctl_set_processor_ip_t ip;
    ih264d_ctl_set_processor_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
    op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* allocate an output buffer descriptor */
struct OutBuf {
    ivd_out_bufdesc_t desc;
    UWORD8 *bufs[3];
    OutBuf() {
        memset(&desc, 0, sizeof(desc));
        for (int i = 0; i < 3; i++) bufs[i] = NULL;
    }
    void alloc() {
        // generous fixed-size planes, enough for typical fuzz resolutions
        const UWORD32 sz = 1920 * 1088;
        desc.u4_num_bufs = 3;
        for (int i = 0; i < 3; i++) {
            UWORD32 s = (i == 0) ? sz : (sz / 4);
            bufs[i] = (UWORD8 *) malloc(s);
            desc.pu1_bufs[i] = bufs[i];
            desc.u4_min_out_buf_size[i] = s;
        }
    }
    ~OutBuf() {
        for (int i = 0; i < 3; i++) free(bufs[i]);
    }
};

static IV_API_CALL_STATUS_T decode_frame(iv_obj_t *codec, const uint8_t *data,
                                         size_t size, ivd_out_bufdesc_t *out,
                                         size_t *consumed) {
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = *out;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
    *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*consumed) *consumed = 4;
    return ret;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    // Carve control fields from a tiny header and leave the stream payload
    // byte-for-byte compatible with the reference harness's mapping.
    uint8_t num_cores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;
    IVD_ARCH_T arch = supportedArchitectures[data[OFFSET_ARCH] %
                                             (sizeof(supportedArchitectures) /
                                              sizeof(supportedArchitectures[0]))];

    // Control the reset cadence from the fuzz input (do NOT clamp to safe):
    // a 0 means reset before every decode call; this drives the root cause.
    uint8_t reset_period = data[OFFSET_TGT_LAYER];

    iv_obj_t *codec = create_codec();
    if (!codec) return 0;

    set_arch(codec, arch);
    set_cores(codec, num_cores);
    set_params(codec, IVD_DECODE_FRAME);

    OutBuf ob;
    ob.alloc();

    const uint8_t *p = data;
    size_t remaining = size;
    int call = 0;

    while (remaining > 0 && call < kMaxNumDecodeCalls) {
        // NEW ROUTE: interleave reset (isvcd_ctl -> isvcd_reset ->
        // isvcd_free_dynamic_bufs) between decode calls. This frees the
        // dynamic buffers while decode state may still reference them -
        // exactly the assumption the faulting MC path makes.
        if (reset_period == 0 || (call > 0 && (call % (reset_period + 1)) == 0)) {
            reset_codec(codec);
            // After reset the decoder expects headers again; re-set params to
            // keep driving full-frame decode onto (possibly stale) state.
            set_params(codec, IVD_DECODE_FRAME);
        }

        size_t consumed = 0;
        decode_frame(codec, p, remaining, &ob.desc, &consumed);
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = remaining;
        p += consumed;
        remaining -= consumed;
        call++;
    }

    delete_codec(codec);
    return 0;
}