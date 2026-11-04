// Sibling-bug harness for H7: WelsDec::CWelsDecoder::DecodeParser (parse-only route).
//
// Root cause under test: after a resolution change (SyncPictureResolutionExt ->
// WelsRequestMem -> DestroyPicBuff -> FreePicture) the SPicture buffers in the DPB
// are freed while stale pointers remain reachable from the reference lists and the
// error-concealment path; the MMCO / reference-marking code then writes to freed
// memory in SetUnRef.
//
// The PoC for this crash was shaped for the generic decode harness (DecodeFrameNoDelay).
// This harness drives the SAME bytes through the PARSE-ONLY public entry point
// (bParseOnly=1 -> DecodeParser), which routes through the same
// WelsDecodeBs -> CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef chain
// that the fix (if any) may have only hardened on the full-decode path.
//
// It also exercises the error-concealment option explicitly so the EC marking path
// is live, and feeds the stream in NAL-sized chunks exactly as the reference harness
// turns bytes into API input (raw Annex-B bytes, no re-encoding, no length prefix).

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET; // disable logging while fuzzing

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Parse-only mode: this is the key divergence from the reference harness.
  // It selects the DecodeParser public entry point and the bParseOnly branch
  // inside WelsDecodeBs / CheckAndFinishLastPic.
  sDecParam.bParseOnly = true;
  // Keep EC active so MarkECFrameAsRef (the crashing region's EC entry) stays live
  // even when the full-decode path would short-circuit on bParseOnly.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Copy input into a working buffer, appending a start code so the final NAL
  // is terminated the same way the reference harness does it.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  const int32_t iTotal = (int32_t)size;

  SParserBsInfo sDstParseInfo;
  memset(&sDstParseInfo, 0, sizeof(sDstParseInfo));

  // Split the stream into NAL-sized slices at Annex-B start codes and feed each
  // slice to the parse-only API, mirroring the reference harness's slicing so the
  // recorded PoC remains a valid seed. This drives the same parsed state
  // (SPS resolution change + adaptive reference marking) through DecodeParser.
  int32_t iBufPos = 0;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; i < iTotal; i++) {
      if (iBufPos + i + 3 >= iTotal + 4)
        break;
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstParseInfo, 0, sizeof(sDstParseInfo));
    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sDstParseInfo);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream style call with empty input, as the full-decode path does,
  // to make CheckAndFinishLastPic run error concealment on any pending AU with the
  // stale reference lists in place.
  memset(&sDstParseInfo, 0, sizeof(sDstParseInfo));
  pDecoder->DecodeParser(NULL, 0, &sDstParseInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}