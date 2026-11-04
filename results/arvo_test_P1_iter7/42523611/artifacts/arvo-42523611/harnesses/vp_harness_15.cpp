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

/* The svc_dec_fuzzer binary links only the SVC decoder; use its public API. */
#define ivd_api_function isvcd_api_function

/* ---- aligned alloc/free passed to the codec (same as reference harness) ---- */
static void *fz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void fz_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

static const IVD_ARCH_T kArchs[] = {
    ARCH_X86_SSSE3, ARCH_X86_SSE42, ARCH_X86_GENERIC,
    ARCH_ARM_NONEON, ARCH_ARMV8_GENERIC};
static const int kNumArchs = (int) (sizeof(kArchs) / sizeof(kArchs[0]));

/* ------------------------------------------------------------------ */
/* Create an SVC decoder instance.                                     */
/* ------------------------------------------------------------------ */
static iv_obj_t *create_codec() {
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fz_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = fz_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) return NULL;

    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    return codec;
}

static void delete_codec(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t del_ip;
    isvcd_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

static void set_arch(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_num_cores_ip_t ip;  /* reuse a ctl struct's size base */
    (void) ip;
    ih264d_ctl_set_processor_ip_t proc_ip;
    ih264d_ctl_set_processor_op_t proc_op;
    memset(&proc_ip, 0, sizeof(proc_ip));
    memset(&proc_op, 0, sizeof(proc_op));
    proc_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    proc_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
    proc_ip.u4_arch = arch;
    proc_ip.u4_soc = SOC_GENERIC;
    proc_ip.u4_num_cores = 1;
    proc_ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
    proc_op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *) &proc_ip, (void *) &proc_op);
}

static void set_params(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ih264d_ctl_set_config_ip_t ip;
    ih264d_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* The root cause: IVD_CMD_VIDEO_CTL reset frees dynamic buffers. */
static void reset_codec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip;
    ivd_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* ------------------------------------------------------------------ */
/* Output buffer handling                                              */
/* ------------------------------------------------------------------ */
static const UWORD32 kMaxDim = 1920;

struct OutBufs {
    ivd_out_bufdesc_t desc;
    uint8_t *mem[IVD_VIDDEC_MAX_IO_BUFFERS];
    OutBufs() { memset(this, 0, sizeof(*this)); }
    void alloc(UWORD32 wd, UWORD32 ht) {
        free_all();
        if (wd == 0) wd = 320;
        if (ht == 0) ht = 240;
        if (wd > kMaxDim) wd = kMaxDim;
        if (ht > kMaxDim) ht = kMaxDim;
        UWORD32 ysz = wd * ht;
        UWORD32 csz = (wd * ht) >> 2;
        desc.u4_num_bufs = 3;
        desc.u4_min_num_bufs = 3;
        desc.u4_min_out_buf_size[0] = ysz;
        desc.u4_min_out_buf_size[1] = csz;
        desc.u4_min_out_buf_size[2] = csz;
        mem[0] = (uint8_t *) malloc(ysz);
        mem[1] = (uint8_t *) malloc(csz);
        mem[2] = (uint8_t *) malloc(csz);
        desc.pu1_bufs[0] = mem[0];
        desc.pu1_bufs[1] = mem[1];
        desc.pu1_bufs[2] = mem[2];
    }
    void free_all() {
        for (int i = 0; i < IVD_VIDDEC_MAX_IO_BUFFERS; i++) {
            if (mem[i]) { free(mem[i]); mem[i] = NULL; }
        }
        memset(&desc, 0, sizeof(desc));
    }
    ~OutBufs() { free_all(); }
};

/* ------------------------------------------------------------------ */
/* Decode one chunk of the stream.                                     */
/* ------------------------------------------------------------------ */
static IV_API_CALL_STATUS_T decode_chunk(iv_obj_t *codec, const uint8_t *data,
                                         size_t size, OutBufs *obufs,
                                         size_t *consumed, UWORD32 *out_wd,
                                         UWORD32 *out_ht) {
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = obufs->desc;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

    *consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (*consumed == 0) *consumed = 4;

    *out_wd = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
    *out_ht = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
    return ret;
}

/* ------------------------------------------------------------------ */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /* --- Carve control fields from the first bytes --- */
    /* Byte 0 chooses architecture (drives SSSE3 vs other MC filter path). */
    IVD_ARCH_T arch = kArchs[data[0] % kNumArchs];
    /* Byte 1: decode mode (full picture vs header-only toggling). */
    IVD_VIDEO_DECODE_MODE_T mode =
        (data[1] & 1) ? IVD_DECODE_FRAME : IVD_DECODE_HEADER;
    /* Byte 2 is a bitmask that lets the fuzzer decide WHERE to inject a reset:
       between decode calls. This directly exercises the root-cause assumption
       (dynamic buffers freed by reset while decode state still references them). */
    uint8_t reset_mask = data[2];
    /* Byte 3: how aggressively to re-enter decode after a reset. */
    uint8_t reinject = data[3];

    const uint8_t *payload = data;
    size_t payload_size = size;

    iv_obj_t *codec = create_codec();
    if (!codec) return 0;

    set_arch(codec, arch);
    set_params(codec, IVD_DECODE_FRAME);

    OutBufs obufs;
    obufs.alloc(0, 0);

    size_t offset = 0;
    int call_no = 0;
    const int kMaxCalls = 64;

    UWORD32 cur_wd = 0, cur_ht = 0;

    while (offset < payload_size && call_no < kMaxCalls) {
        const uint8_t *chunk = payload + offset;
        size_t remaining = payload_size - offset;

        size_t consumed = 0;
        UWORD32 wd = 0, ht = 0;
        decode_chunk(codec, chunk, remaining, &obufs, &consumed, &wd, &ht);

        /* Track geometry; realloc output buffers if the stream reports a new
           picture size (a resolution change is one trigger for reset+realloc). */
        if (wd && ht && (wd != cur_wd || ht != cur_ht)) {
            cur_wd = wd;
            cur_ht = ht;
            obufs.alloc(wd, ht);
        }

        /* Root-cause probe: inject a RESET between decode calls at
           fuzzer-chosen points, then immediately feed the SAME chunk again so
           motion compensation runs against possibly-freed dynamic buffers. */
        if (reset_mask & (1u << (call_no & 7))) {
            reset_codec(codec);
            /* Re-apply mode so the next decode walks the inter-pred path. */
            if (reinject & 1) {
                set_params(codec, mode);
            }
            /* Re-enter decode with the same chunk after the reset. */
            size_t consumed2 = 0;
            UWORD32 wd2 = 0, ht2 = 0;
            decode_chunk(codec, chunk, remaining, &obufs, &consumed2, &wd2, &ht2);
            if (wd2 && ht2 && (wd2 != cur_wd || ht2 != cur_ht)) {
                cur_wd = wd2;
                cur_ht = ht2;
                obufs.alloc(wd2, ht2);
            }
        }

        if (consumed == 0) consumed = 4;
        offset += consumed;
        call_no++;
    }

    delete_codec(codec);
    return 0;
}