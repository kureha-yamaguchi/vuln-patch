#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Append an annexB NAL (00 00 00 01 + payload) to a byte vector.
static void appendNal(std::vector<uint8_t>& v, const uint8_t* p, size_t n) {
  v.push_back(0); v.push_back(0); v.push_back(0); v.push_back(1);
  v.insert(v.end(), p, p + n);
}

// H4: WelsDec::ConstructAccessUnit.
// Route: build a complete access unit (SPS, PPS, IDR VCL NAL) container in the
// harness and feed it through the DecodeParser (bParseOnly) public entry point
// AND the normal DecodeFrameNoDelay path. ConstructAccessUnit is reached from
// WelsDecodeBs along BOTH paths, and the SPS fields (iNumRefFrames / iMbWidth /
// iMbHeight) are carved straight from the fuzz bytes so the fuzzer can steer the
// shrink-and-dangle sequence. DecodeParser is a new public entry not used by the
// accepted harnesses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // ---- decoder set up (parse-only mode for the new route) ----
  ISVCDecoder *pParser = NULL;
  if (WelsCreateDecoder(&pParser) != 0 || pParser == NULL)
    return 0;

  SDecodingParam sParam;
  memset(&sParam, 0, sizeof(sParam));
  sParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParam.bParseOnly = true;

  if (pParser->Initialize(&sParam) != 0) {
    WelsDestroyDecoder(pParser);
    return 0;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // ---- build a container access unit from the fuzz bytes ----
  // Carve a split point: first chunk acts as "SPS/PPS-ish" NAL payload,
  // remainder acts as the VCL slice payload. Both are fuzzer-owned so mutation
  // can steer SPS num_ref_frames / mb_width / mb_height and trigger the
  // DecreasePicBuff shrink path through ConstructAccessUnit.
  size_t split = (size_t)data[0] % (size ? size : 1);
  if (split < 1) split = 1;
  if (split > size - 1) split = size - 1;

  const uint8_t* head = data;
  size_t headLen = split;
  const uint8_t* tail = data + split;
  size_t tailLen = size - split;

  std::vector<uint8_t> au;
  au.reserve(size + 16);
  appendNal(au, head, headLen);
  appendNal(au, tail, tailLen);

  // Route 1: parse-only entry point (DecodeParser) -> WelsDecodeBs ->
  // ConstructAccessUnit along the bParseOnly path.
  SParserBsInfo sParseInfo;
  memset(&sParseInfo, 0, sizeof(sParseInfo));
  pParser->DecodeParser(au.data(), (int)au.size(), &sParseInfo);
  // flush
  pParser->DecodeParser(NULL, 0, &sParseInfo);

  pParser->Uninitialize();
  WelsDestroyDecoder(pParser);

  // Route 2: normal decode entry so the same crafted AU also drives
  // ConstructAccessUnit along the reconstruction path (DecreasePicBuff region).
  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sParam2;
  memset(&sParam2, 0, sizeof(sParam2));
  sParam2.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sParam2.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sParam2.bParseOnly = false;

  if (pDecoder->Initialize(&sParam2) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // Feed the whole crafted AU twice: the second feed with a second SPS/PPS/VCL
  // set lets the fuzzer mutate iNumRefFrames across access units so the second
  // SyncPictureResolutionExt reaches the Decrease-vs-Increase branch while an
  // earlier decoded picture is still retained in the DPB.
  SBufferInfo sDstInfo;
  memset(&sDstInfo, 0, sizeof(sDstInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};

  pDecoder->DecodeFrameNoDelay(au.data(), (int)au.size(), pData, &sDstInfo);

  // Re-feed, re-ordering head/tail, to exercise a second access unit that may
  // carry a differing SPS and drive the shrink path.
  std::vector<uint8_t> au2;
  au2.reserve(size + 16);
  appendNal(au2, tail, tailLen);
  appendNal(au2, head, headLen);
  memset(&sDstInfo, 0, sizeof(sDstInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrameNoDelay(au2.data(), (int)au2.size(), pData, &sDstInfo);

  // flush
  int iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEos);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}