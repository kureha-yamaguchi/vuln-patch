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

// H6: Drive the DPB-shrink logic (DecreasePicBuff via WelsRequestMem /
// SyncPictureResolutionExt / ConstructAccessUnit) through the parse-only
// public entry point DecodeParser -- a route no accepted harness takes.
//
// To keep the crash coming from the region's unchecked assumption
// (DecreasePicBuff ref-remap over stale pictures) rather than from
// unrelated defects in error-concealment (NeedErrorCon / CheckAndFinishLastPic)
// or CABAC bitstream reallocation (InitCabacDecEngineFromBS), we set
// ERROR_CON_DISABLE so the error-concealment / finish-last-picture path is
// not exercised on partial/corrupt slices. We still feed the same multi-SPS
// annexB shape so the SPS num_ref_frames shrink reaches the Decrease path.
//
// The SPS field byte that encodes num_ref_frames (in the raw payload) is
// handed straight to the fuzzer: we splice fuzz bytes into the SPS bodies so
// the ref-list size changes across access units, driving Increase vs Decrease.

namespace {

// Emit a start-code-prefixed NAL into out, returns new length.
size_t emit_nal(uint8_t* out, size_t off, const uint8_t* nal, size_t nal_len) {
  out[off++] = 0x00;
  out[off++] = 0x00;
  out[off++] = 0x00;
  out[off++] = 0x01;
  memcpy(out + off, nal, nal_len);
  return off + nal_len;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve controlling fields.
  if (size < 8) return 0;

  // Carve the controlling fields explicitly from the fuzz bytes. These feed
  // the SPS bodies so num_ref_frames / dimensions vary (give the fuzzer the
  // whole range; do not clamp to "safe" values).
  const uint8_t sps_mix_a = data[0];
  const uint8_t sps_mix_b = data[1];
  const uint8_t sps_mix_c = data[2];
  const uint8_t sps_mix_d = data[3];

  // The remainder of the fuzz input is spliced in as additional VCL/SPS
  // payload so mutation of the PoC flows into the parsed state.
  const uint8_t* payload = data + 4;
  const size_t payload_len = size - 4;

  // Build an annexB container in the harness. We take the PoC's own byte
  // shape (the recorded PoC IS a multi-SPS annexB stream) but assemble it so
  // the parse-only decoder starts already inside the right dialect. We splice
  // the carved/raw fuzz bytes into the SPS fields that drive the ref list.
  //
  // SPS #1 body (NAL type 7). The bytes after the NAL header encode
  // profile/level/seq_parameter_set_id and num_ref_frames; we let fuzz bytes
  // land on them.
  uint8_t sps1[] = {
    0x67,                   // nal header: SPS
    0x42,                   // profile_idc (baseline-ish)
    0x00,                   // constraint flags
    0x1e,                   // level_idc
    sps_mix_a,              // fuzz-controlled (sps_id / num_ref region)
    sps_mix_b,              // fuzz-controlled (dimensions region)
    0x95, 0x98, 0x2c, 0x4e  // tail from PoC
  };

  // PPS (NAL type 8).
  uint8_t pps1[] = {
    0x68, 0xcb, 0xff, 0x20, 0xc0
  };

  // SPS #2 body -- a second sequence parameter set that shrinks/grows the
  // ref list relative to SPS #1, driving the Increase/Decrease branch.
  uint8_t sps2[] = {
    0x67,
    0x64,                   // profile_idc (high) as in PoC "gd"
    0x20, 0x20,
    sps_mix_c,              // fuzz-controlled
    sps_mix_d,              // fuzz-controlled
    0xd9, 0x20, 0xff, 0xff, 0x20
  };

  uint8_t pps2[] = {
    0x68, 0xcb, 0xff, 0x20, 0xc0
  };

  // IDR slice (NAL type 5, "41"/"65") to force bNewSeqBegin processing and
  // make the DPB allocation/reallocation path run.
  uint8_t idr1[] = {
    0x65, 0x9a, 0x20, 0x6c, 0xff, 0x20, 0x20, 0x20, 0x20
  };
  uint8_t idr2[] = {
    0x65, 0x9e, 0xff, 0x05, 0x6b, 0x20, 0x20, 0xff, 0x00, 0x20, 0x20, 0x20, 0x20
  };

  // Assemble the full bitstream: SPS1 PPS1 IDR1  SPS2 PPS2 IDR2  + fuzz tail.
  // The sequence of two SPS with differing ref counts, each followed by an
  // IDR, is what drives WelsRequestMem to take Increase on the first and
  // Decrease on the second (or vice versa), reaching DecreasePicBuff.
  const size_t cap = sizeof(sps1) + sizeof(pps1) + sizeof(idr1) +
                     sizeof(sps2) + sizeof(pps2) + sizeof(idr2) +
                     payload_len + 64 + 8;
  std::unique_ptr<uint8_t[]> buf(new uint8_t[cap]);
  size_t off = 0;

  off = emit_nal(buf.get(), off, sps1, sizeof(sps1));
  off = emit_nal(buf.get(), off, pps1, sizeof(pps1));
  off = emit_nal(buf.get(), off, idr1, sizeof(idr1));
  off = emit_nal(buf.get(), off, sps2, sizeof(sps2));
  off = emit_nal(buf.get(), off, pps2, sizeof(pps2));
  off = emit_nal(buf.get(), off, idr2, sizeof(idr2));

  // Splice the raw fuzz tail as an additional NAL so mutations reach parsing.
  if (payload_len > 0) {
    buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x00; buf[off++] = 0x01;
    memcpy(buf.get() + off, payload, payload_len);
    off += payload_len;
  }

  // ---- decoder lifecycle ----
  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // ERROR_CON_DISABLE keeps us off the error-concealment / NeedErrorCon /
  // CheckAndFinishLastPic path so crashes come from the DPB-shrink region.
  sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Request parse-only mode: this is the H6 distinct route (DecodeParser).
  sDecParam.bParseOnly = true;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Drive the constructed bitstream through the parse-only entry point.
  // Internally: DecodeParser -> WelsDecodeBs -> ConstructAccessUnit ->
  // SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff.
  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  pDecoder->DecodeParser(buf.get(), (int)off, &sParserInfo);

  // Flush: re-enter the parse path with end-of-stream so any deferred
  // DPB reallocation runs on the retained (possibly stale) picture state.
  int iEnd = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEnd);
  memset(&sParserInfo, 0, sizeof(sParserInfo));
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}