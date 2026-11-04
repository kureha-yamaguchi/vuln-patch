/*
 * H9 harness: ih264_inter_pred_luma_vert_qpel (scalar/C luma vert MC).
 *
 * Root cause under test: the SVC enhancement-layer decode path keeps using
 * prediction/reference buffer pointers (ps_pred->pu1_y_ref etc.) across an
 * IVD_CMD_VIDEO_CTL reset that frees those dynamic buffers. The SSSE3 variant
 * was the recorded crash; this harness drives the SAME stream, but forces the
 * decoder architecture to a scalar / non-SSSE3 config so the MC function table
 * selects the C qpel/vert filter (ih264_inter_pred_luma_vert_qpel) over the
 * freed reference data instead of the SSSE3 copy.
 *
 * New route vs. accepted set:
 *   - Selects IVD_ARCH_T = ARCH_ARM_NONEON / ARCH_X86_GENERIC (scalar C
 *     function pointers) via the public IVD_CMD_VIDEO_CTL / SET_PARAMS path,
 *     so the C filter is exercised, not the SSSE3 one.
 *   - Carves the architecture-selection and reset-cadence fields from the fuzz
 *     bytes and gives libFuzzer the whole range.
 *
 * The anchor PoC bytes are passed to IVD_CMD_VIDEO_DECODE exactly as the
 * reference harness does (raw stream, no re-encoding, no length prefix).
 */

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

#define ivd_api_function isvcd_api_function

namespace {

const IVD_ARCH_T kScalarArchs[] = {ARCH_ARM_NONEON, ARCH_X86_GENERIC};

void *aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

void aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

iv_obj_t *createDecoder() {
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

    iv_obj_t *codec = NULL;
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

void deleteDecoder(iv_obj_t *codec) {
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(codec, (void *)&del_ip, (void *)&del_op);
}

/* Force the scalar (non-SSSE3) architecture so the C luma vert qpel filter is
 * selected into the MC function-pointer table. This is the whole point of H9. */
void setArchitecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_config_ip_t s_ip{};
    isvcd_ctl_set_config_op_t s_op{};
    isvcd_ctl_set_num_cores_ip_t *dummy = NULL;
    (void)dummy;

    /* Use the architecture-selection CTL sub-command. */
    ih264d_ctl_set_processor_ip_t arch_ip{};
    ih264d_ctl_set_processor_op_t arch_op{};
    arch_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    arch_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
    arch_ip.u4_arch = arch;
    arch_ip.u4_soc = SOC_GENERIC;
    arch_ip.u4_num_cores = 1;
    arch_ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
    arch_op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
    isvcd_api_function(codec, (void *)&arch_ip, (void *)&arch_op);
    (void)s_ip;
    (void)s_op;
}

void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t s_ctl_ip{};
    isvcd_ctl_set_config_op_t s_ctl_op{};
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    s_ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);
    isvcd_api_function(codec, (void *)&s_ctl_ip, (void *)&s_ctl_op);
}

/* The reset command: this is the operation at the head of the root-cause free
 * chain (isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> free_dynamic_bufs).
 * We interleave it with decode calls so that stale pred/ref pointers survive a
 * reset into the next decode. */
void resetDecoder(iv_obj_t *codec) {
    isvcd_ctl_reset_ip_t r_ip{};
    isvcd_ctl_reset_op_t r_op{};
    r_ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    r_ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
    r_ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
    r_op.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);
    isvcd_api_function(codec, (void *)&r_ip, (void *)&r_op);
}

IV_API_CALL_STATUS_T decodeFrame(iv_obj_t *codec, const uint8_t *data,
                                 size_t size, size_t *consumed) {
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);
    *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*consumed) *consumed = 4;
    return ret;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /* Carve control fields from the head of the fuzz input; give libFuzzer the
     * whole range of each (no clamping to "safe" values). */
    const uint8_t arch_sel = data[0];
    const uint8_t reset_cadence = data[1];      /* reset every N frames (N>=1) */
    const uint8_t reset_mid = data[2];          /* reset in the middle of stream */

    IVD_ARCH_T arch = kScalarArchs[arch_sel % (sizeof(kScalarArchs) /
                                               sizeof(kScalarArchs[0]))];

    iv_obj_t *codec = createDecoder();
    if (!codec) return 0;

    /* Pin the C scalar MC path so the qpel/vert C filter is selected. */
    setArchitecture(codec, arch);
    setParams(codec, IVD_DECODE_FRAME);

    /* Feed the whole buffer (including the carved header bytes) as the SVC
     * stream, exactly as the reference harness maps (data, size) -> decode.
     * We keep the entire payload so the anchor PoC still parses. */
    const uint8_t *stream = data;
    size_t remaining = size;
    size_t offset = 0;

    const uint8_t cadence = (uint8_t)((reset_cadence & 0x07) + 1);
    uint32_t frame_idx = 0;
    int calls = 0;
    const int kMaxCalls = 128;

    /* Optional early reset to free dynamic buffers before the first slice MC,
     * so the decode walks over freed pred/ref buffers via the C filter. */
    if (reset_mid & 0x1) {
        resetDecoder(codec);
        setArchitecture(codec, arch);
        setParams(codec, IVD_DECODE_FRAME);
    }

    while (remaining > 0 && calls < kMaxCalls) {
        size_t consumed = 0;
        decodeFrame(codec, stream + offset, remaining, &consumed);
        if (consumed > remaining) consumed = remaining;
        offset += consumed;
        remaining -= consumed;
        frame_idx++;
        calls++;

        /* Interleave resets with decode to drive the reset-vs-stale-pointer
         * assumption: free dynamic bufs, then keep decoding the same stream. */
        if ((frame_idx % cadence) == 0) {
            resetDecoder(codec);
            /* Re-pin scalar arch after reset; reset reinitialises the decoder
             * (isvcd_init_decoder) which may re-select function pointers. */
            setArchitecture(codec, arch);
            setParams(codec, IVD_DECODE_FRAME);
        }
    }

    deleteDecoder(codec);
    return 0;
}