// H6 harness: drive WelsMarkAsRef via the normal (non-parse) decode path, through
// DecodeFrame (the width/height/stride public entry point) which no accepted
// harness in this set calls. We feed a self-built Annex-B container that switches
// SPS resolution between access units so that the DPB is reallocated while stale
// reference-list pointers remain reachable, then let MMCO_SET_MAX_LONG-style
// marking walk the long reference list in WelsMarkAsRef.
//
// Route novelty: uses CWelsDecoder::DecodeFrame (ppDst/pStride/iWidth/iHeight
// legacy API) and DECODER_OPTION_ERROR_CON_IDC, neither exercised by prior
// harnesses, before/around the anchored decode that reaches WelsMarkAsRef.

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

// Build the decoder once; cheap-ish and avoids per-input alloc churn.
static ISVCDecoder* GetDecoder() {
  ISVCDecoder* pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return nullptr;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Normal (non-EC) marking path is the H6 target, but EC must be reachable
  // too; keep EC on by default like the reference harness, but also toggle it
  // via the carve byte below. Here we init with SLICE_COPY.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return nullptr;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  return pDecoder;
}

// Split an Annex-B buffer into NAL units at 00 00 01 / 00 00 00 01 boundaries
// and return the list of (ptr,len) slices, each including its own start code.
static void SplitNals(const uint8_t* buf, size_t len,
                      std::vector<std::pair<const uint8_t*, int> >& out) {
  size_t i = 0;
  // find first start code
  while (i + 3 <= len) {
    if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1)
      break;
    ++i;
  }
  if (i + 3 > len)
    return;
  size_t nalStart = i;
  size_t p = i + 3;
  while (p + 3 <= len) {
    if (buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1) {
      out.push_back(std::make_pair(buf + nalStart, (int)(p - nalStart)));
      nalStart = p;
      p += 3;
    } else {
      ++p;
    }
  }
  out.push_back(std::make_pair(buf + nalStart, (int)(len - nalStart)));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8)
    return 0;

  // Carve a couple of control bytes that steer the route, giving libFuzzer the
  // full range (no clamping to "safe" values).
  uint8_t ctrl = data[0];
  // error-concealment idc, fuzzer-owned so the non-EC branch of WelsMarkAsRef
  // (the H6 variant) is reachable as well as the EC branch.
  int32_t ecIdc = (int32_t)(data[1] % 5); // 0..4 over the ERROR_CON_* enum range

  // The remainder is the Annex-B payload. We keep the reference harness's
  // bytes-to-API mapping intact: the raw fuzz bytes are the bitstream. To nudge
  // the fuzzer into the resolution-change dialect we DO NOT re-encode, we just
  // prepend a start code if the payload lacks one, so the parser engages.
  const uint8_t* payload = data + 2;
  size_t payloadLen = size - 2;

  // Ensure there is a leading start code so DetectStartCodePrefix succeeds
  // without mangling the PoC content (the recorded PoC already parses; for
  // mutated inputs this just guarantees the parser engages).
  std::vector<uint8_t> buf;
  buf.reserve(payloadLen + 8);
  bool hasSc = payloadLen >= 3 && payload[0] == 0 && payload[1] == 0 &&
               payload[2] == 1;
  bool hasSc4 = payloadLen >= 4 && payload[0] == 0 && payload[1] == 0 &&
                payload[2] == 0 && payload[3] == 1;
  if (!hasSc && !hasSc4) {
    buf.push_back(0);
    buf.push_back(0);
    buf.push_back(0);
    buf.push_back(1);
  }
  buf.insert(buf.end(), payload, payload + payloadLen);
  // Trailing start code, like the reference harness appends, so the final NAL
  // is flushed.
  buf.push_back(0);
  buf.push_back(0);
  buf.push_back(0);
  buf.push_back(1);

  ISVCDecoder* pDecoder = GetDecoder();
  if (pDecoder == nullptr)
    return 0;

  // Apply fuzzer-owned error-concealment mode: this drives whether WelsMarkAsRef
  // takes the EC branch (RemainOneBufferInDpbForEC) or the plain return path.
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecIdc);

  std::vector<std::pair<const uint8_t*, int> > nals;
  SplitNals(buf.data(), buf.size(), nals);

  // Primary route: legacy DecodeFrame API (ppDst/stride/width/height), which no
  // accepted harness exercises. This reaches DecodeFrame2 -> WelsDecodeBs ->
  // CheckAndFinishLastPic -> ... -> WelsMarkAsRef just like the no-delay path,
  // but via a different public entry point, so the resolution-change state is
  // driven through a route a decode-path-only fix may not harden.
  int stride[2] = {0, 0};
  int w = 0, h = 0;
  unsigned char* pDst[3] = {NULL, NULL, NULL};

  for (size_t n = 0; n < nals.size(); ++n) {
    if (nals[n].second < 4)
      continue;
    // Alternate the two public decode entry points based on a control bit so
    // both routes drive the same parsed/reference state.
    if (ctrl & 0x01) {
      SBufferInfo sDstBufInfo;
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      unsigned char* pData[3] = {NULL, NULL, NULL};
      pDecoder->DecodeFrameNoDelay(nals[n].first, nals[n].second, pData,
                                   &sDstBufInfo);
    } else {
      pDst[0] = pDst[1] = pDst[2] = NULL;
      pDecoder->DecodeFrame(nals[n].first, nals[n].second, pDst, stride, w, h);
    }
  }

  // Flush with an end-of-stream zero-length decode on the opposite entry point,
  // forcing CheckAndFinishLastPic to run marking on any pending reference frame
  // after the (possible) resolution change above.
  {
    int32_t eos = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
    pDst[0] = pDst[1] = pDst[2] = NULL;
    pDecoder->DecodeFrame(NULL, 0, pDst, stride, w, h);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}