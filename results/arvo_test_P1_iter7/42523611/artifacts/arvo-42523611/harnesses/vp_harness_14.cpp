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

/* The MVC decoder entry point. Declared here with the same signature seen in
 * decoder/mvc/imvcd_api.c; it is the public dispatch the MVC fuzzer uses. */
extern "C" IV_API_CALL_STATUS_T imvcd_api_function(iv_obj_t *ps_dec_hdl,
                                                   void *pv_ip, void *pv_op);

/* Aligned alloc/free supplied to the codec, mirroring the reference harness. */
static void *mvc_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size)
{
    void *buf = NULL;
    (void) ctxt;
    if(0 != posix_memalign(&buf, alignment, size))
    {
        return NULL;
    }
    return buf;
}

static void mvc_aligned_free(void *ctxt, void *buf)
{
    (void) ctxt;
    free(buf);
}

#define MVC_MAX_OUT_BUFS 3
#define MVC_MAX_OUT_BUF_SIZE (4 * 1024 * 1024)

/* State kept across inputs: codec handle, out buffers, dims. */
namespace {

iv_obj_t *g_codec = nullptr;
UWORD8 *g_out_bufs[MVC_MAX_OUT_BUFS] = {nullptr, nullptr, nullptr};
UWORD32 g_out_buf_size[MVC_MAX_OUT_BUFS] = {0, 0, 0};

/* Create the MVC decoder via the public MVC create command. */
bool create_mvc_codec()
{
    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = mvc_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = mvc_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        imvcd_api_function(NULL, (void *) &create_ip, (void *) &create_op);

    if(ret != IV_SUCCESS)
    {
        return false;
    }
    g_codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if(g_codec == nullptr)
    {
        return false;
    }
    g_codec->pv_fxns = (void *) &imvcd_api_function;
    g_codec->u4_size = sizeof(iv_obj_t);
    return true;
}

/* Put the codec in frame-decode mode (not header-only). */
void set_decode_mode()
{
    ivd_ctl_set_config_ip_t ctl_ip;
    ivd_ctl_set_config_op_t ctl_op;
    memset(&ctl_ip, 0, sizeof(ctl_ip));
    memset(&ctl_op, 0, sizeof(ctl_op));

    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ctl_ip.u4_disp_wd = 0;
    ctl_ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ctl_ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ctl_ip.e_vid_dec_mode = IVD_DECODE_FRAME;
    ctl_ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_set_config_op_t);

    imvcd_api_function(g_codec, (void *) &ctl_ip, (void *) &ctl_op);
}

/* Issue a reset control command — this is the root-cause trigger:
 * reset -> init_decoder -> free_dynamic_bufs while downstream state still
 * references the old allocations. */
void reset_codec()
{
    ivd_ctl_reset_ip_t ctl_ip;
    ivd_ctl_reset_op_t ctl_op;
    memset(&ctl_ip, 0, sizeof(ctl_ip));
    memset(&ctl_op, 0, sizeof(ctl_op));

    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);

    imvcd_api_function(g_codec, (void *) &ctl_ip, (void *) &ctl_op);
}

void alloc_out_bufs()
{
    for(int i = 0; i < MVC_MAX_OUT_BUFS; i++)
    {
        if(g_out_bufs[i] == nullptr)
        {
            g_out_bufs[i] = (UWORD8 *) malloc(MVC_MAX_OUT_BUF_SIZE);
            g_out_buf_size[i] = MVC_MAX_OUT_BUF_SIZE;
        }
    }
}

/* One decode call over (buf, len). Returns bytes consumed. */
UWORD32 decode_frame(const uint8_t *buf, size_t len, UWORD32 *p_err)
{
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) buf;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) len;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);

    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_num_bufs = MVC_MAX_OUT_BUFS;
    for(int i = 0; i < MVC_MAX_OUT_BUFS; i++)
    {
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.pu1_bufs[i] = g_out_bufs[i];
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_min_out_buf_size[i] =
            g_out_buf_size[i];
    }

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    imvcd_api_function(g_codec, (void *) &dec_ip, (void *) &dec_op);

    if(p_err) *p_err = dec_op.s_ivd_video_decode_op_t.u4_error_code;
    UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if(consumed == 0) consumed = 4;
    return consumed;
}

bool ensure_codec()
{
    if(g_codec != nullptr) return true;
    if(!create_mvc_codec()) return false;
    alloc_out_bufs();
    set_decode_mode();
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Minimum so the MVC decode path does its > 16 byte check and still has a
     * couple of control bytes to carve. */
    if(size < 8)
    {
        return 0;
    }

    if(!ensure_codec())
    {
        return 0;
    }

    /* Carve control fields from the first bytes — give the fuzzer the full
     * range of these; they decide when we interleave the reset that frees the
     * dynamic buffers relative to decode of the MVC stream. */
    const uint8_t ctl_byte = data[0];
    const uint8_t reset_period = data[1]; /* decode calls between resets */

    /* Payload is the raw remainder, fed as-is to the MVC decode command,
     * exactly like the reference harness feeds (data, size) with no re-encode.
     * The PoC bytes thus arrive at the MVC parser verbatim. */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Optionally reset BEFORE decoding: this reaches
     * imvcd_ctl -> reset -> free_dynamic_bufs before the decode re-populates
     * them, probing whether the MVC decode path revalidates buffer pointers. */
    if(ctl_byte & 0x01)
    {
        reset_codec();
    }

    size_t ofst = 0;
    int calls = 0;
    const int kMaxCalls = 64;
    /* Reset trigger counter — 0 means never, otherwise reset every N calls. */
    int period = (reset_period == 0) ? 0 : (reset_period & 0x1f) + 1;

    while(ofst < payload_len && calls < kMaxCalls)
    {
        UWORD32 err = 0;
        UWORD32 consumed = decode_frame(payload + ofst, payload_len - ofst, &err);

        if(consumed == 0) consumed = 4;
        ofst += consumed;
        calls++;

        /* On a resolution change the real harness resets and re-feeds. Here we
         * deliberately reset (freeing dynamic bufs) and continue decoding the
         * SAME stream — the exact reset-during-decode sequence the root cause
         * describes, now via the MVC entry point. */
        if((err & 0xFF) == IVD_RES_CHANGED)
        {
            reset_codec();
            /* re-feed same slice after reset: stale downstream pointers */
            decode_frame(payload + (ofst >= consumed ? ofst - consumed : 0),
                         payload_len - (ofst >= consumed ? ofst - consumed : 0),
                         &err);
        }

        /* Periodic reset interleaved mid-stream, driven by the fuzzed field. */
        if(period != 0 && (calls % period) == 0)
        {
            reset_codec();
        }
    }

    /* Final control-driven reset to exercise the teardown path after decode
     * populated buffers. */
    if(ctl_byte & 0x02)
    {
        reset_codec();
        /* one more decode after the terminal reset to drive MC over whatever
         * the reset left dangling */
        if(payload_len > 0)
        {
            UWORD32 err = 0;
            decode_frame(payload, payload_len, &err);
        }
    }

    /* Keep codec alive across inputs (static) so init happens once; never
     * delete here — the library still owns it. */
    return 0;
}