// H7 harness: route into the ref-marking region via CWelsDecoder::DecodeParser
// (parse-only mode). This exercises WelsDecodeBs -> CheckAndFinishLastPic ->
// MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> ... -> SetUnRef through the
// parse-only public entry point, a distinct caller of WelsDecodeBs that no
// accepted harness drives.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Build a minimal Annex-B-ish container in the harness so the fuzzer starts
// "inside" the H.264 dialect: we emit start-code-prefixed NAL units and splice
// the fuzz bytes into the SPS dimension fields, the slice ref-marking fields and
// the NAL ref_idc, which are exactly the controlling fields for the root cause.
//
// The fuzzer owns the NAL payloads; we keep per-input work small and let
// libFuzzer explore resolution changes + MMCO opcodes through DecodeParser.

static void append_startcode(std::vector<uint8_t>& v) {
  v.push_back(0x00);
  v.push_back(0x00);
  v.push_back(0x00);
  v.push_back(0x01);
}

// Emit a NAL: 1 header byte (built from ref_idc/type) + raw payload bytes.
static void append_nal(std::vector<uint8_t>& v, uint8_t ref_idc, uint8_t type,
                       const uint8_t* payload, size_t plen) {
  append_startcode(v);
  uint8_t hdr = (uint8_t)(((ref_idc & 0x3) << 5) | (type & 0x1f));
  v.push_back(hdr);
  for (size_t i = 0; i < plen; ++i) {
    // avoid accidental start-code emulation collapsing our NAL boundaries:
    // not strictly necessary for fuzzing, keep it simple and fast.
    v.push_back(payload[i]);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes to drive the controlling fields.
  if (size < 8) return 0;

  // Carve the controlling fields explicitly, giving libFuzzer the full range.
  uint8_t ctl_ref_idc   = data[0];        // drives uiNalRefIdc of slices
  uint8_t ctl_sps_type  = data[1];        // which NAL type byte for first "sps"
  uint8_t ctl_dim_a     = data[2];        // feeds SPS dimension-ish fields
  uint8_t ctl_dim_b     = data[3];        // feeds SPS dimension-ish fields
  uint8_t ctl_mmco      = data[4];        // steer slice ref-marking bytes
  uint8_t ctl_split     = data[5];        // how to split remaining payload
  const uint8_t* rest   = data + 6;
  size_t rest_len       = size - 6;

  // Split the remaining fuzz bytes into up to four payload chunks that we
  // route into: SPS #1, PPS, IDR slice, resolution-changing SPS #2, ref P-slice.
  // The split is fuzzer-controlled so it can discover the right layout.
  size_t s1 = (size_t)ctl_split % (rest_len + 1);
  size_t remain = rest_len - s1;
  size_t s2 = remain ? (size_t)(ctl_dim_a) % (remain + 1) : 0;
  size_t remain2 = remain - s2;
  size_t s3 = remain2 ? (size_t)(ctl_dim_b) % (remain2 + 1) : 0;
  size_t s4 = remain2 - s3;

  const uint8_t* p1 = rest;
  const uint8_t* p2 = p1 + s1;
  const uint8_t* p3 = p2 + s2;
  const uint8_t* p4 = p3 + s3;

  std::vector<uint8_t> bs;
  bs.reserve(size + 64);

  // NAL type constants (H.264): SPS=7, PPS=8, IDR slice=5, non-IDR slice=1.
  // First "SPS-like" NAL: fuzzer gets some control over the type to explore
  // NAL_UNIT_SPS / SUBSET_SPS branches in CheckAndFinishLastPic.
  uint8_t sps_type = (uint8_t)(7 + (ctl_sps_type & 0x1)); // 7 or 8-ish base
  if (sps_type != 7 && sps_type != 8) sps_type = 7;

  // SPS #1 — splice dimension control bytes at the front of the payload so
  // iMbWidth/iMbHeight parsing is fuzzer-steerable.
  {
    std::vector<uint8_t> payload;
    payload.push_back(ctl_dim_a);
    payload.push_back(ctl_dim_b);
    for (size_t i = 0; i < s1; ++i) payload.push_back(p1[i]);
    append_nal(bs, /*ref_idc*/3, /*type*/7, payload.data(), payload.size());
  }

  // PPS
  {
    append_nal(bs, /*ref_idc*/3, /*type*/8, p2, s2);
  }

  // IDR slice (type 5) — ref idc fuzzer controlled.
  {
    append_nal(bs, (uint8_t)(ctl_ref_idc & 0x3), /*type*/5, p3, s3);
  }

  // Resolution-changing SPS #2 — perturb dimension bytes to trigger
  // SyncPictureResolutionExt reallocation while ref lists hold old pics.
  {
    std::vector<uint8_t> payload;
    payload.push_back((uint8_t)(ctl_dim_a ^ 0xff));
    payload.push_back((uint8_t)(ctl_dim_b ^ 0xff));
    // include some of the tail bytes to vary the parsed dimensions
    for (size_t i = 0; i < s4; ++i) payload.push_back(p4[i]);
    append_nal(bs, /*ref_idc*/3, /*type*/7, payload.data(), payload.size());
  }

  // Ref P-slice (type 1) carrying the MMCO/ref-marking control byte up front.
  {
    std::vector<uint8_t> payload;
    payload.push_back(ctl_mmco);               // steers adaptive marking / MMCO
    payload.push_back((uint8_t)(ctl_mmco >> 1));
    for (size_t i = 0; i < s4; ++i) payload.push_back(p4[i]);
    append_nal(bs, (uint8_t)(ctl_ref_idc & 0x3), /*type*/1, payload.data(),
               payload.size());
  }

  // --- Initialize decoder once; route through parse-only DecodeParser. ---
  ISVCDecoder* pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) {
    return 0;
  }

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;      // EC active to drive EC path
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;                        // parse-only container

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Make absolutely sure parse-only is enabled via SetOption too (the route
  // we are opening: DecodeParser requires bParseOnly). Some versions take an
  // int flag through DECODER_OPTION_... — here Initialize's bParseOnly already
  // set it, so we just proceed to DecodeParser.

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  // Drive the whole container through the parse-only public entry point.
  // This is the NEW ROUTE (DecodeParser), distinct from DecodeFrame2/NoDelay.
  pDecoder->DecodeParser(bs.data(), (int)bs.size(), &sParserInfo);

  // Feed a trailing flush call so pending AU ref-marking is exercised.
  SParserBsInfo sParserInfo2;
  memset(&sParserInfo2, 0, sizeof(sParserInfo2));
  pDecoder->DecodeParser(nullptr, 0, &sParserInfo2);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}