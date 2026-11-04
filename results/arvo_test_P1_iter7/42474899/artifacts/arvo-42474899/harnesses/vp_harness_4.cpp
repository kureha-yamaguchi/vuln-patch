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

// Build annex-B NAL: emit 00 00 00 01 start code + payload.
static void AppendNal(std::vector<uint8_t>& v, const uint8_t* p, size_t n) {
  v.push_back(0); v.push_back(0); v.push_back(0); v.push_back(1);
  v.insert(v.end(), p, p + n);
}

#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Parse-only mode driven via DecodeParser -- a distinct public entry point
  // into WelsDecodeBs/ConstructAccessUnit/SyncPictureResolutionExt/WelsRequestMem,
  // reached with pParam->bParseOnly = true (a path DecodeFrame2 rejects).
  if (size < 8) return 0;

  // Carve controlling fields explicitly, give fuzzer the full range.
  // These bytes get spliced into SPS payload positions that influence
  // num_ref_frames / mb width/height after exp-golomb parsing.
  uint8_t ctl0 = data[0];
  uint8_t ctl1 = data[1];
  uint8_t ctl2 = data[2];
  uint8_t ctl3 = data[3];

  const uint8_t* payload = data + 4;
  size_t payload_len = size - 4;

  // Construct a multi-access-unit annex-B stream.
  // The idea: first a param-set + IDR sequence, then a second SPS with a
  // DIFFERENT num_ref_frames (carved from fuzz bytes) + IDR, forcing the
  // iPicQueueSize to shrink -> DecreasePicBuff path while an old decoded
  // picture may still be retained in the DPB.
  std::vector<uint8_t> bs;
  bs.reserve(size + 128);

  // --- First SPS (NAL type 7). Profile/level fixed, fuzz the rest. ---
  {
    std::vector<uint8_t> sps;
    sps.push_back(0x67);        // nal_ref_idc=3, type=7 (SPS)
    sps.push_back(0x42);        // profile_idc (baseline)
    sps.push_back(0x00);        // constraint flags
    sps.push_back(0x0a);        // level_idc
    // seq_parameter_set_id + geometry + num_ref_frames carved from fuzz:
    sps.push_back(ctl0);
    sps.push_back(ctl1);
    sps.push_back(ctl2);
    sps.push_back(0x20);
    AppendNal(bs, sps.data(), sps.size());
  }

  // --- PPS (NAL type 8). ---
  {
    uint8_t pps[] = {0x68, 0xcb, 0xff, 0x20, 0xc0};
    AppendNal(bs, pps, sizeof(pps));
  }

  // --- First IDR slice (NAL type 5): fuzz payload drives slice header. ---
  {
    std::vector<uint8_t> idr;
    idr.push_back(0x65);        // nal_ref_idc=3, type=5 (IDR)
    size_t take = payload_len / 2;
    idr.insert(idr.end(), payload, payload + take);
    AppendNal(bs, idr.data(), idr.size());
  }

  // --- Second SPS with a DIFFERENT num_ref_frames (shrink path). ---
  {
    std::vector<uint8_t> sps;
    sps.push_back(0x67);
    sps.push_back(0x42);
    sps.push_back(0x00);
    sps.push_back(0x0a);
    // flip the carved control bytes so ref-list size differs between the
    // two sequences -> Increase vs Decrease branch in WelsRequestMem.
    sps.push_back(ctl3);
    sps.push_back((uint8_t)(ctl1 ^ 0xff));
    sps.push_back((uint8_t)(ctl2 + 1));
    sps.push_back(0x2c);
    AppendNal(bs, sps.data(), sps.size());
  }

  // --- PPS again. ---
  {
    uint8_t pps[] = {0x68, 0xcb, 0xff, 0x20, 0xc0};
    AppendNal(bs, pps, sizeof(pps));
  }

  // --- Second IDR slice: remaining fuzz payload. ---
  {
    std::vector<uint8_t> idr;
    idr.push_back(0x65);
    size_t take = payload_len / 2;
    idr.insert(idr.end(), payload + take, payload + payload_len);
    AppendNal(bs, idr.data(), idr.size());
  }

  // Initialize decoder in PARSE-ONLY mode (distinct from the reference harness).
  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;   // <-- key: routes through DecodeParser path

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Drive the whole constructed stream through DecodeParser (parse-only entry),
  // feeding NAL-by-NAL on start-code boundaries so each AU is submitted and
  // ConstructAccessUnit / SyncPictureResolutionExt / WelsRequestMem run per AU.
  SParserBsInfo sBsInfo;
  memset(&sBsInfo, 0, sizeof(sBsInfo));

  const uint8_t* buf = bs.data();
  int32_t total = (int32_t)bs.size();
  int32_t pos = 0;

  while (pos < total) {
    // find next start code after this one
    int32_t next = pos + 4;
    while (next + 3 < total) {
      if (buf[next] == 0 && buf[next+1] == 0 &&
          ((buf[next+2] == 0 && buf[next+3] == 1) || buf[next+2] == 1)) {
        break;
      }
      next++;
    }
    if (next + 3 >= total) next = total;

    int32_t chunk = next - pos;
    if (chunk > 0) {
      memset(&sBsInfo, 0, sizeof(sBsInfo));
      pDecoder->DecodeParser(buf + pos, chunk, &sBsInfo);
    }
    pos = next;
  }

  // Flush through the parse path too (end-of-stream re-entry).
  memset(&sBsInfo, 0, sizeof(sBsInfo));
  pDecoder->DecodeParser(NULL, 0, &sBsInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}