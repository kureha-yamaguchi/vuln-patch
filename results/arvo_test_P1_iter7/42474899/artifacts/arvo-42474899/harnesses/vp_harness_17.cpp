#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H10: drive a crafted annexB stream that enables CABAC B-slices and shrinks
// the ref list across sequences, through the NOT-yet-exercised public entry
// CWelsDecoder::DecodeFrame (legacy stride/width/height API), which reaches
// DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem -> DecreasePicBuff, and on the decode side can reach
// WelsDecodeMbCabacBSliceBaseMode0 for B slices with CABAC entropy coding.

// We splice fuzz bytes into a NAL payload so the fuzzer owns the ref_idx_l0/l1,
// direct-mode and residual bits of the B slice while we fix the container
// (start codes + NAL headers) that steer the decoder into the CABAC/B-slice
// and ref-list-shrinking branches.

static ISVCDecoder* g_pDecoder = nullptr;

static void ensure_decoder() {
  if (g_pDecoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&g_pDecoder);
  if (!g_pDecoder) return;
  g_pDecoder->Initialize(&sDecParam);
  int iLevelSetting = (int)WELS_LOG_QUIET;
  g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
}

// Append a NAL (start code + bytes) to an output vector-like buffer.
static void append_nal(std::unique_ptr<uint8_t[]>& buf, size_t& len, size_t cap,
                       const uint8_t* nal, size_t nalLen) {
  static const uint8_t sc[4] = {0, 0, 0, 1};
  if (len + 4 + nalLen > cap) return;
  memcpy(buf.get() + len, sc, 4);
  len += 4;
  memcpy(buf.get() + len, nal, nalLen);
  len += nalLen;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ensure_decoder();
  if (!g_pDecoder) return 0;

  // Need some fuzz bytes to carve the controlling fields.
  if (size < 8) {
    // still feed something small through DecodeFrame to exercise flush path.
  }

  // --- Carve controlling fields from the first bytes ---
  // These directly influence the Decrease-vs-Increase branch and the
  // CABAC/B-slice route. We give libFuzzer the full byte range (no clamping
  // to "safe" values) for the ref-count / dimension / slice-type bytes.
  uint8_t ctl0 = size > 0 ? data[0] : 0;  // num_ref_frames-ish for seq 1
  uint8_t ctl1 = size > 1 ? data[1] : 0;  // num_ref_frames-ish for seq 2 (shrink)
  uint8_t ctl2 = size > 2 ? data[2] : 0;  // mb width-ish
  uint8_t ctl3 = size > 3 ? data[3] : 0;  // mb height-ish
  uint8_t ctl4 = size > 4 ? data[4] : 0;  // slice_type / cabac selector
  // remainder is the payload the fuzzer owns for the B-slice body.
  const uint8_t* payload = size > 5 ? data + 5 : data;
  size_t payloadLen = size > 5 ? size - 5 : 0;

  // Build an annexB stream. We lay down a plausible NAL skeleton and splice
  // the controlling bytes + fuzz payload into the fields that matter. The
  // decoder's own parser decides validity; our job is to start inside the
  // right dialect (CABAC PPS, B slice, shrinking ref list) rather than make
  // the fuzzer discover it.

  size_t cap = size + 256;
  std::unique_ptr<uint8_t[]> stream(new uint8_t[cap]);
  size_t slen = 0;

  // --- NAL 1: SPS (sequence 1), carrying ctl0 as num_ref_frames driver ---
  // nal_unit_type 7 (SPS). We encode a minimal-ish SPS whose ref/dim bytes
  // come from the fuzz control bytes, so GetTargetRefListSize changes between
  // sequences.
  {
    uint8_t sps1[16];
    size_t n = 0;
    sps1[n++] = 0x67;            // forbidden_zero=0, nal_ref_idc=3, type=7 (SPS)
    sps1[n++] = 66;              // profile_idc (baseline-ish)
    sps1[n++] = 0x00;            // constraint flags
    sps1[n++] = 30;              // level_idc
    sps1[n++] = ctl0;            // steers seq_parameter_set_id / ue bits
    sps1[n++] = ctl2;            // steers pic_width_in_mbs
    sps1[n++] = ctl3;            // steers pic_height_in_map_units
    sps1[n++] = ctl0;            // steers num_ref_frames path
    sps1[n++] = 0x80;            // rbsp trailing
    append_nal(stream, slen, cap, sps1, n);
  }

  // --- NAL 2: PPS with entropy_coding_mode_flag=1 (CABAC) ---
  {
    uint8_t pps[8];
    size_t n = 0;
    pps[n++] = 0x68;             // type=8 (PPS), nal_ref_idc=3
    pps[n++] = ctl4;             // steers pps_id / entropy_coding_mode bit area
    pps[n++] = 0xC0;             // bits toward entropy_coding_mode_flag=1
    pps[n++] = 0x80;             // trailing
    append_nal(stream, slen, cap, pps, n);
  }

  // --- NAL 3: IDR slice (establishes DPB with seq-1 ref list) ---
  {
    uint8_t idr[32];
    size_t n = 0;
    idr[n++] = 0x65;             // type=5 (IDR), nal_ref_idc=3
    idr[n++] = 0x88;             // first_mb=0, slice_type=I (ue/se area)
    idr[n++] = ctl0;             // pps_id / frame_num driver
    idr[n++] = 0x80;
    // splice a little fuzz payload into the IDR body too
    size_t take = payloadLen < 8 ? payloadLen : 8;
    for (size_t i = 0; i < take && n < sizeof(idr); i++) idr[n++] = payload[i];
    append_nal(stream, slen, cap, idr, n);
  }

  // --- NAL 4: SPS (sequence 2) that SHRINKS num_ref_frames via ctl1 ---
  // This is the knob that pushes GetTargetRefListSize smaller => Decrease path,
  // while the DPB still holds dangling previously-decoded pictures.
  {
    uint8_t sps2[16];
    size_t n = 0;
    sps2[n++] = 0x67;            // SPS
    sps2[n++] = 66;
    sps2[n++] = 0x00;
    sps2[n++] = 30;
    sps2[n++] = ctl1;            // different seq id / ref driver (shrink)
    sps2[n++] = ctl2;            // same or different dims (resolution branch)
    sps2[n++] = ctl3;
    sps2[n++] = ctl1;            // shrinking num_ref_frames
    sps2[n++] = 0x80;
    append_nal(stream, slen, cap, sps2, n);
  }

  // --- NAL 5: CABAC B slice referencing both lists; fuzzer owns body bits ---
  {
    // Build into a heap buffer sized by the payload so the fuzzer owns
    // ref_idx_l0/l1 and direct-mode bits that reach
    // WelsDecodeMbCabacBSliceBaseMode0 and its ref caches.
    size_t bodyCap = payloadLen + 8;
    std::unique_ptr<uint8_t[]> bslice(new uint8_t[bodyCap]);
    size_t n = 0;
    bslice[n++] = 0x61;          // type=1 (non-IDR coded slice), nal_ref_idc=3
    bslice[n++] = 0x80;          // first_mb_in_slice=0 (ue)
    // slice_type field area — ctl4 steers toward B_SLICE (1 or 6)
    bslice[n++] = ctl4;
    bslice[n++] = ctl1;          // pps_id / frame_num ref into shrunk list
    // remainder: fuzzer-owned CABAC residual / mvd / ref_idx / direct bits
    for (size_t i = 0; i < payloadLen && n < bodyCap; i++) bslice[n++] = payload[i];
    append_nal(stream, slen, cap, bslice.get(), n);
  }

  // --- Append a trailing start code (matches reference harness convention) ---
  {
    static const uint8_t sc[4] = {0, 0, 0, 1};
    if (slen + 4 <= cap) {
      memcpy(stream.get() + slen, sc, 4);
      slen += 4;
    }
  }

  // --- Drive through the NEW ROUTE: CWelsDecoder::DecodeFrame (legacy API) ---
  // This public entry is not exercised by the accepted harnesses; it calls
  // DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
  // -> WelsRequestMem -> DecreasePicBuff, and the B-slice path can reach
  // WelsDecodeMbCabacBSliceBaseMode0.
  unsigned char* pDst[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  // Feed the AUs one NAL-boundary at a time so each SPS/IDR/B-slice is a
  // distinct access unit, forcing the cross-sequence ref-list shrink.
  size_t pos = 0;
  while (pos + 4 <= slen) {
    // find next start code after pos+4
    size_t next = pos + 4;
    while (next + 4 <= slen) {
      if (stream[next] == 0 && stream[next + 1] == 0 &&
          stream[next + 2] == 0 && stream[next + 3] == 1)
        break;
      next++;
    }
    size_t chunk = (next + 4 <= slen) ? (next - pos) : (slen - pos);
    if (chunk < 4) break;
    g_pDecoder->DecodeFrame((const unsigned char*)(stream.get() + pos),
                            (int)chunk, pDst, iStride, iWidth, iHeight);
    pos = next;
  }

  // Flush via the same legacy API (end-of-stream re-entry into the DPB logic).
  int iEnd = 1;
  g_pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
  g_pDecoder->DecodeFrame(nullptr, 0, pDst, iStride, iWidth, iHeight);

  return 0;
}