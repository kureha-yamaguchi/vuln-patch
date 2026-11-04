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

// H2: RemainOneBufferInDpbForEC sibling route.
//
// Root cause: after a resolution change (SyncPictureResolutionExt ->
// WelsRequestMem -> DestroyPicBuff -> FreePicture) the SPicture buffers are
// freed while stale pointers remain reachable from the reference lists. The
// EC-cleanup path RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref ->
// SetUnRef then writes to freed memory.
//
// This harness drives EC-active decoding (SetOption ERROR_CON_IDC chosen from
// fuzz bytes, left un-clamped) through DecodeFrameNoDelay, and additionally
// exercises the output/flush path via DECODER_OPTION_NUM_OF_FRAMES_REMAINING_
// IN_BUFFER + repeated flush DecodeFrame2(NULL,0) calls -- a route none of the
// accepted harnesses take. The fuzzer owns the MMCO index and resolution
// deltas inside the carved payload so it can reach an invalid MMCO opcode that
// forces RemainOneBufferInDpbForEC after a resolution change.

static bool g_inited = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // --- Carve control fields from the head of the input. ---
  // These drive the EC mode and are deliberately NOT clamped to the "safe"
  // set: giving libFuzzer the whole range lets it select ERROR_CON_DISABLE vs
  // the EC modes that actually enter RemainOneBufferInDpbForEC.
  int iEcIdc = (int)(data[0] % 5); // maps across ERROR_CON_* enum range
  // How many trailing flush/reorder calls to issue after feeding the stream.
  int iFlushRounds = (int)(data[1] & 0x07);
  // Remaining header bytes [2..] are the Annex-B payload the fuzzer mutates.

  const uint8_t *payload = data + 2;
  size_t payloadSize = size - 2;

  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // EC active by default (the PoC dialect); the resolution-change UAF only
  // reaches the EC cleanup when EC is enabled.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // NEW ROUTE: explicitly select the EC mode through the option API from the
  // fuzz byte. This lets mutations flip between EC-active (enters
  // RemainOneBufferInDpbForEC) and EC-disabled paths.
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  // Build an Annex-B working buffer: copy payload and append a trailing start
  // code so the final NAL is terminated the same way the reference harness
  // does.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[payloadSize + 4]);
  memcpy(pBuf.get(), payload, payloadSize);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadSize, &uiStartCode[0], 4);

  SBufferInfo sDstBufInfo;
  uint8_t *pData[3] = {NULL, NULL, NULL};

  // Feed the stream NAL-by-NAL exactly as the reference harness slices on
  // start codes -- same bytes-to-API mapping so the recorded PoC remains a
  // valid seed. We iterate over the whole buffer finding start-code splits.
  size_t total = payloadSize; // original (unpadded) length used for slicing
  size_t iBufPos = 0;
  while (iBufPos < total) {
    size_t i;
    for (i = 0; i < total; i++) {
      if (iBufPos + i + 3 >= total + 4)
        break;
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;

    // Anchored call: drive the same parsed state through DecodeFrameNoDelay,
    // the entry that reaches CheckAndFinishLastPic -> MarkECFrameAsRef ->
    // WelsMarkAsRef -> MMCO -> RemainOneBufferInDpbForEC under EC mode.
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, (int)iSliceSize, pData,
                                 &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  // End-of-stream to force any pending AU / EC frame to be finished, which is
  // where the resolution-change-stale-list cleanup runs.
  int iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEos);

  // NEW ROUTE: flush the decoder output buffer via the remaining-frames query
  // and repeated no-input DecodeFrame2 calls (DecodeFrameNoDelay issues a
  // second DecodeFrame2(NULL,0) which lands in ReorderPicturesInDisplay).
  // No accepted harness exercises this flush/reorder path.
  for (int r = 0; r < iFlushRounds; r++) {
    int iRemaining = 0;
    pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                        &iRemaining);
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    // Flush decode: NULL/0 triggers end-of-stream processing + reorder output.
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  (void)g_inited;
  return 0;
}