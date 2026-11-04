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
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/* Create an SVC decoder instance. Returns NULL on failure. */
static iv_obj_t *create_codec() {
    iv_obj_t *codec = NULL;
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

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) return NULL;
    codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *)&ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void delete_codec(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(codec, (void *)&del_ip, (void *)&del_op);
}

/* Force a specific (scalar/C) architecture so the MC function-pointer table
 * selects ih264_inter_pred_luma_vert_qpel (the C twin) instead of the SSSE3
 * version. This is the H9 route. */
static void set_architecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_config_ip_t ctl_ip{};
    isvcd_ctl_set_config_op_t ctl_op{};
    /* Reuse the num-cores control message to carry arch selection via the
     * dedicated arch control. */
    isvcd_ctl_set_num_cores_ip_t nc_ip{};
    isvcd_ctl_set_num_cores_op_t nc_op{};
    (void)ctl_ip;
    (void)ctl_op;

    /* Set arch through the architecture control command. */
    {
        ih264d_ctl_set_processor_ip_t arch_ip{};
        ih264d_ctl_set_processor_op_t arch_op{};
        arch_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        arch_ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
        arch_ip.u4_arch = arch;
        arch_ip.u4_soc = SOC_GENERIC;
        arch_ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
        arch_op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
        isvcd_api_function(codec, (void *)&arch_ip, (void *)&arch_op);
    }

    (void)nc_ip;
    (void)nc_op;
}

static void set_num_cores(iv_obj_t *codec, UWORD32 cores) {
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = cores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

static void set_params(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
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
    isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

/* Issue the reset control — this is the root cause trigger: it frees the
 * dynamic buffers (ih264d_free_dynamic_bufs) while decode-side state may still
 * hold pointers into them. */
static void reset_codec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    isvcd_api_function(codec, (void *)&ip, (void *)&op);
}

/* Decode a buffer. On resolution change, replicate the reference harness's
 * reset+re-feed behaviour. */
static IV_API_CALL_STATUS_T decode_frame(iv_obj_t *codec, const uint8_t *data,
                                         size_t size, size_t *bytes_consumed,
                                         ivd_out_bufdesc_t *out_buf,
                                         bool do_reset_on_res_change) {
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = *out_buf;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

    if (do_reset_on_res_change &&
        IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
        reset_codec(codec);
        ret = isvcd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
    }

    *bytes_consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*bytes_consumed) *bytes_consumed = 4;
    return ret;
}

/* Allocate output buffers large enough for typical frames. */
static void alloc_out_buf(ivd_out_bufdesc_t *out, uint8_t **backing,
                          uint32_t wd, uint32_t ht) {
    const uint32_t comp = wd * ht;
    out->u4_num_bufs = 3;
    out->u4_min_out_buf_size[0] = comp;
    out->u4_min_out_buf_size[1] = comp >> 2;
    out->u4_min_out_buf_size[2] = comp >> 2;
    backing[0] = (uint8_t *)malloc(comp);
    backing[1] = (uint8_t *)malloc(comp >> 2);
    backing[2] = (uint8_t *)malloc(comp >> 2);
    out->pu1_bufs[0] = backing[0];
    out->pu1_bufs[1] = backing[1];
    out->pu1_bufs[2] = backing[2];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* The SVC decode path requires enough bytes to parse headers + a slice. */
    if (size < 32) return 0;

    /* ---- Carve control fields from a header we synthesize ourselves, so
     * the fuzzer starts inside the right dialect (scalar/C MC + reset) while
     * the PoC bytes still flow verbatim to the decode API. ----
     *
     * We do NOT consume a prefix from the stream that goes to the decoder:
     * the WHOLE (data, size) is fed to IVD_CMD_VIDEO_DECODE exactly as the
     * reference harness does. The controlling fields below are derived from
     * a copy of the first bytes so libFuzzer can steer them, but the decoder
     * input is unchanged. */

    /* Scalar/C architectures only: this forces the C qpel vert filter
     * (ih264_inter_pred_luma_vert_qpel) instead of the SSSE3 copy (H9). */
    static const IVD_ARCH_T kScalarArchs[] = {
        ARCH_ARM_NONEON, ARCH_X86_GENERIC, ARCH_ARMV8_GENERIC};
    const IVD_ARCH_T arch = kScalarArchs[data[0] % 3];

    /* num cores: fuzzer-controlled 1..4 */
    const UWORD32 num_cores = (data[1] % 4) + 1;

    /* Whether to interleave a reset inside the decode sequence (the root
     * cause: free dynamic bufs while decode-side state still points in). */
    const bool interleave_reset = (data[2] & 0x1) != 0;

    /* How many decode calls before the reset-then-redecode (keeps state live
     * across the free). */
    const uint32_t calls_before_reset = (data[3] % 3);

    iv_obj_t *codec = create_codec();
    if (!codec) return 0;

    set_num_cores(codec, num_cores);
    set_architecture(codec, arch);
    set_params(codec, IVD_DECODE_FRAME);

    /* Output buffers. Start modest; grow on resolution report. */
    uint8_t *backing[3] = {nullptr, nullptr, nullptr};
    ivd_out_bufdesc_t out_buf{};
    memset(&out_buf, 0, sizeof(out_buf));
    alloc_out_buf(&out_buf, backing, 1920, 1088);

    size_t offset = 0;
    size_t bytes_consumed = 0;
    uint32_t call = 0;
    const uint32_t kMaxCalls = 64;

    /* Drive the full stream through the SVC decode path (feeding the PoC bytes
     * exactly: whole remaining buffer, no re-encode). Interleave a reset so
     * the C-path MC reads freed reference/pred buffers. */
    while (offset < size && call < kMaxCalls) {
        bytes_consumed = 0;
        decode_frame(codec, data + offset, size - offset, &bytes_consumed,
                     &out_buf, /*do_reset_on_res_change=*/true);

        /* Root-cause interleave: after some decode calls, issue a RESET
         * (frees dynamic bufs) then immediately re-feed the SAME remaining
         * bytes, so decode resumes against reallocated/freed geometry on the
         * scalar MC path. */
        if (interleave_reset && call == calls_before_reset) {
            reset_codec(codec);
            /* Re-assert scalar arch so the C filter path remains selected
             * after the realloc. */
            set_architecture(codec, arch);
            set_params(codec, IVD_DECODE_FRAME);
            size_t bc2 = 0;
            decode_frame(codec, data + offset, size - offset, &bc2, &out_buf,
                         /*do_reset_on_res_change=*/false);
        }

        if (bytes_consumed == 0 || bytes_consumed > (size - offset))
            bytes_consumed = (size - offset);
        offset += bytes_consumed;
        call++;
    }

    /* Flush + one more reset-then-decode to probe a reset arriving at the
     * boundary between pictures (another route into the stale-buffer window). */
    if (interleave_reset) {
        reset_codec(codec);
        set_architecture(codec, arch);
        set_params(codec, IVD_DECODE_FRAME);
        size_t bc = 0;
        if (size > 16)
            decode_frame(codec, data, size, &bc, &out_buf,
                         /*do_reset_on_res_change=*/false);
    }

    delete_codec(codec);
    for (int i = 0; i < 3; i++) free(backing[i]);
    return 0;
}