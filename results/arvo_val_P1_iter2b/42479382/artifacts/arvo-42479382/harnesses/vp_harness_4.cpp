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

// Sibling-bug harness for the heap-use-after-free in WelsDec::SetUnRef.
//
// Root cause: a resolution change inside WelsDecodeBs drives
// SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff -> FreePicture,
// freeing DPB SPicture objects, while the EC / MMCO reference-marking path
// (CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
//  MMCOProcess -> WelsDelLongFromListSetUnref -> SetUnRef) still holds dangling
// pointers into those freed pictures.
//
// New route vs. the reference harness:
//   * feed the whole buffer in a SINGLE DecodeFrame2 call so WelsDecodeBs runs
//     its own internal start-code scanner / NAL splitter (DetectStartCodePrefix,
//     ParseNalHeader, ParseNonVclNal, CheckAndFinishLastPic) rather than the
//     harness pre-splitting NALs;
//   * exercise the decoder-option entry points DECODER_OPTION_ERROR_CON_IDC and
//     DECODER_OPTION_END_OF_STREAM MID-STREAM, toggling the error-concealment
//     idc between the two DecodeFrame2 feeds. This reaches the EC marking path
//     (MarkECFrameAsRef) through a different context state (NeedErrorCon /
//     eEcActiveIdc transitions) than the reference harness, while keeping the
//     same (data,size)->bitstream mapping that makes the recorded PoC a valid
//     seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));

  // Keep the reference harness's byte-to-API mapping: raw bytes + trailing
  // start code appended, passed straight to the decode API.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Derive an error-concealment mode from the first byte so mutations explore
  // the various EC idc paths (which gate MarkECFrameAsRef / ImplementErrorCon).
  int iEcInitial;
  switch (data[0] & 0x03) {
    case 0:  iEcInitial = ERROR_CON_DISABLE; break;
    case 1:  iEcInitial = ERROR_CON_FRAME_COPY; break;
    case 2:  iEcInitial = ERROR_CON_SLICE_COPY; break;
    default: iEcInitial = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }

  sDecParam.eEcActiveIdc = (ERROR_CON_IDC) iEcInitial;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Option entry point not used by the reference harness: explicitly set the
  // error-concealment idc through SetOption (route through CWelsDecoder option
  // handling into m_pDecContext->pParam->eEcActiveIdc).
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcInitial);

  uint8_t *pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // First feed: entire buffer in one call. WelsDecodeBs does its own NAL
  // splitting, running the full parse -> AU-finish -> EC-marking chain and any
  // mid-stream resolution change that frees DPB pictures.
  pDecoder->DecodeFrame2(pBuf.get(), (int)(size + 4), pData, &sDstBufInfo);

  // Toggle error-concealment mid-stream to a DIFFERENT idc, then feed again.
  // This changes the EC/NeedErrorCon decision for any AU whose completion is
  // deferred, re-entering MarkECFrameAsRef with a different context state while
  // the reference pic lists may still reference freed pictures from the first
  // feed's resolution handling.
  int iEcSecond = (iEcInitial == ERROR_CON_DISABLE)
                      ? (int) ERROR_CON_SLICE_COPY
                      : (int) ERROR_CON_DISABLE;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcSecond);

  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = nullptr;

  // Second feed replays the same bytes through the now-primed context, driving
  // CheckAndFinishLastPic -> MarkECFrameAsRef along a second route.
  pDecoder->DecodeFrame2(pBuf.get(), (int)(size + 4), pData, &sDstBufInfo);

  // Flush: end-of-stream, then a NULL/0 decode (the delayed/last-AU path that
  // DecodeFrameNoDelay normally uses) to force completion of any pending AU,
  // which is exactly where the EC marking of a half-decoded frame fires.
  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  pDecoder->DecodeFrame2(nullptr, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}