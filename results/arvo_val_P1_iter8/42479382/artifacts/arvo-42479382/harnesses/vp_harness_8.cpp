#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H1: WelsDelShortFromListSetUnref via MMCO_SHORT2UNUSED after a resolution
// change frees the old pic buffers while stale short-term ref pointers remain
// reachable. We reach WelsMarkAsRef->MMCO->MMCOProcess (short-term branch)
// through the LEGACY DecodeFrame() entry point (DecodeFrame, not
// DecodeFrameNoDelay / DecodeParser), which no accepted harness exercises.
//
// We build the Annex-B container in-harness (start codes, SPS/PPS/IDR, then a
// resolution-changing SPS and a P-slice with adaptive_ref_pic_marking carrying
// an MMCO opcode list ending in SHORT2UNUSED), and splice the fuzzer-owned
// bytes into the slice/MMCO payload so the fuzzer starts inside the right
// dialect.

static ISVCDecoder* g_pDecoder = nullptr;

static void ensure_decoder() {
  if (g_pDecoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Error concealment enabled so the EC ref-marking fallback paths are live
  // (RemainOneBufferInDpbForEC / MarkECFrameAsRef) in addition to the main
  // MMCO short-term path.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&g_pDecoder);
  if (!g_pDecoder) return;
  g_pDecoder->Initialize(&sDecParam);
  int iLevel = (int)WELS_LOG_QUIET;
  g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
}

// Append a start-code-prefixed NAL into buf.
static void emit_nal(std::vector<uint8_t>& buf, const uint8_t* nal, size_t len) {
  buf.push_back(0x00);
  buf.push_back(0x00);
  buf.push_back(0x00);
  buf.push_back(0x01);
  for (size_t i = 0; i < len; ++i) buf.push_back(nal[i]);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ensure_decoder();
  if (!g_pDecoder) return 0;

  // Carve a few controlling bytes from the fuzz input. Give the fuzzer the
  // whole range on the fields that drive the sibling site: the MMCO opcode,
  // the diff_of_pic_nums (short frame num selector), and the SPS dimension
  // deltas that force SyncPictureResolutionExt to reallocate the pic buffer.
  uint8_t ctl0 = size > 0 ? data[0] : 0;
  uint8_t ctl1 = size > 1 ? data[1] : 0;
  uint8_t ctl2 = size > 2 ? data[2] : 0;
  uint8_t ctl3 = size > 3 ? data[3] : 0;
  const uint8_t* payload = (size > 4) ? data + 4 : data;
  size_t payload_len = (size > 4) ? size - 4 : 0;

  std::vector<uint8_t> stream;
  stream.reserve(size + 128);

  // ---- SPS (NAL type 7) establishing resolution A. These are mostly fixed
  // scaffold bytes; the SPS parser is lenient enough that we simply let the
  // real stream from the fuzzer carry richer SPS content too. We provide a
  // plausible minimal SPS prefix then splice fuzz bytes.
  {
    std::vector<uint8_t> sps;
    sps.push_back(0x67); // nal_ref_idc=3, type=7 (SPS)
    // profile_idc, constraint flags, level_idc, then fuzz-controlled tail
    sps.push_back(0x42);           // baseline profile
    sps.push_back(0x00);           // constraint flags
    sps.push_back(0x1e);           // level 3.0
    // The remaining Exp-Golomb coded fields (sps_id, log2_max_frame_num,
    // pic width/height in MBs, num_ref_frames, etc.) come partly from fuzz
    // bytes so dimensions / iNumRefFrames are fuzzer-reachable.
    sps.push_back((uint8_t)(0xA0 ^ ctl0)); // seed sps_id / log2_max_frame_num region
    sps.push_back((uint8_t)(0x10 | (ctl2 & 0x3F))); // width-in-MBs bits (res A)
    sps.push_back((uint8_t)(0x20 | (ctl3 & 0x3F))); // height-in-MBs bits (res A)
    sps.push_back(0x80);
    emit_nal(stream, sps.data(), sps.size());
  }

  // ---- PPS (NAL type 8)
  {
    uint8_t pps[] = {0x68, 0xCE, 0x3C, 0x80};
    emit_nal(stream, pps, sizeof(pps));
  }

  // ---- IDR slice (NAL type 5) to allocate the pic buffers at res A.
  {
    std::vector<uint8_t> idr;
    idr.push_back(0x65); // nal_ref_idc=3, type=5 (IDR)
    idr.push_back(0x88);
    idr.push_back(0x84);
    idr.push_back(0x00);
    // splice some fuzz payload into the IDR slice body
    size_t take = payload_len < 24 ? payload_len : 24;
    for (size_t i = 0; i < take; ++i) idr.push_back(payload[i]);
    if (take == 0) idr.push_back(0x00);
    emit_nal(stream, idr.data(), idr.size());
  }

  // ---- Second SPS changing dimensions (forces SyncPictureResolutionExt ->
  // WelsRequestMem -> DestroyPicBuff -> FreePicture, freeing the old buffers
  // while ref lists still point at them). The dimension deltas are fuzzer
  // controlled (ctl0/ctl1) and deliberately NOT clamped.
  {
    std::vector<uint8_t> sps2;
    sps2.push_back(0x67);
    sps2.push_back(0x42);
    sps2.push_back(0x00);
    sps2.push_back(0x1e);
    sps2.push_back((uint8_t)(0xA0 ^ ctl1));
    sps2.push_back((uint8_t)(0x10 | ((ctl0 + 1) & 0x3F))); // different width -> realloc
    sps2.push_back((uint8_t)(0x20 | ((ctl1 + 1) & 0x3F))); // different height -> realloc
    sps2.push_back(0x80);
    emit_nal(stream, sps2.data(), sps2.size());
  }

  // Re-emit PPS so the P-slice can be parsed after the SPS overwrite.
  {
    uint8_t pps[] = {0x68, 0xCE, 0x3C, 0x80};
    emit_nal(stream, pps, sizeof(pps));
  }

  // ---- Non-IDR P-slice (NAL type 1) carrying dec_ref_pic_marking with
  // adaptive_ref_pic_marking_mode_flag=1 and an MMCO op list. We stuff the
  // fuzzer-owned MMCO opcode (ctl0) and diff_of_pic_nums (ctl1,ctl2,ctl3)
  // into the slice body so MMCOProcess can take the SHORT2UNUSED branch and
  // hand a possibly-freed short-term ref to WelsDelShortFromListSetUnref.
  {
    std::vector<uint8_t> p;
    p.push_back(0x61); // nal_ref_idc=3, type=1 (coded slice, ref)
    // slice header + ref marking region: these bytes steer the bitstream
    // reader into the adaptive marking / MMCO parse. Let the fuzzer own them.
    p.push_back((uint8_t)(0x9A ^ ctl0));
    p.push_back((uint8_t)(0x80 ^ ctl1));
    p.push_back((uint8_t)(0x01 ^ ctl2));
    p.push_back((uint8_t)(0x00 ^ ctl3));
    // Fuzz payload forms the rest of the slice (MMCO opcodes, diffs, etc.).
    size_t take = payload_len;
    // keep per-input work bounded
    if (take > 512) take = 512;
    for (size_t i = 0; i < take; ++i) p.push_back(payload[i]);
    // Trailing bits to give the bit reader something to end on.
    p.push_back(0x80);
    emit_nal(stream, p.data(), p.size());
  }

  // Drive the whole container through the LEGACY DecodeFrame() entry point
  // (distinct public API route not used by the other harnesses). This path
  // reaches WelsDecodeBs -> CheckAndFinishLastPic -> (MarkECFrameAsRef) /
  // DecodeCurrentAccessUnit -> WelsMarkAsRef -> MMCO -> MMCOProcess ->
  // WelsDelShortFromListSetUnref -> SetUnRef, exactly the sibling site.
  unsigned char* pDst[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0, iHeight = 0;

  g_pDecoder->DecodeFrame(stream.data(), (int)stream.size(),
                          pDst, iStride, iWidth, iHeight);

  // Flush any pending AU through the same legacy route so the deferred
  // ref-marking (and EC fallback) runs before returning.
  g_pDecoder->DecodeFrame(nullptr, 0, pDst, iStride, iWidth, iHeight);

  return 0;
}