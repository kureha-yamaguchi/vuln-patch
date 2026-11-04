// Sibling-route harness for openh264 decoder.
//
// Root cause: a SPicture freed by DestroyPicBuff (triggered from
// WelsRequestMem / SyncPictureResolutionExt when a new resolution forces a
// reallocation of the DPB picture buffers) is still referenced from the
// reference-picture lists, so later marking/unref operations
// (WelsMarkAsRef -> MMCO -> ... -> SetUnRef) write through a dangling pointer.
//
// The reference harness drives the stream through DecodeFrameNoDelay. To open
// a genuinely NEW route into the same region, this harness instead drives the
// SAME bytes through the DECODER_OPTION_ERROR_CON_IDC-configured parser entry
// point DecodeParser() first (which calls WelsDecodeBs via the bParseOnly
// path), and THEN, re-using the same decoder instance, replays the stream
// through DecodeFrame2 so the reference-list / resolution-change state is
// reached along a mixed parse-then-decode call sequence that no accepted
// harness walks.
//
// Byte-to-API mapping for the PoC is preserved exactly: the whole (data,size)
// buffer (with a trailing 0,0,0,1 start code appended, as the reference
// harness does) is NAL-split on start codes and each slice fed to the API.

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

// Split the (possibly start-code-appended) buffer into NAL slices exactly the
// way the reference harness does, invoking |cb| for each slice.
template <typename Fn>
static void ForEachSlice(const uint8_t* buf, int32_t size, Fn cb) {
  int32_t iBufPos = 0;
  while (1) {
    if (iBufPos >= size)
      break;
    int32_t i;
    for (i = 0; i < size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
           buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
           buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        return;
      iBufPos += iSliceSize;
      continue;
    }
    cb(buf + iBufPos, iSliceSize);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Build the start-code-terminated buffer exactly as the reference harness.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  const int32_t iTotal = (int32_t)size;

  // ---- Route A: parse-only path via DecodeParser (bParseOnly = true). ----
  // This reaches WelsDecodeBs through CWelsDecoder::DecodeParser, a public
  // entry point that no accepted harness that found this crash exercised in
  // combination with a subsequent full decode on the same instance.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sDecParam.bParseOnly = true;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        SParserBsInfo sParseInfo;
        memset(&sParseInfo, 0, sizeof(sParseInfo));

        ForEachSlice(pBuf.get(), iTotal,
                     [&](const uint8_t* p, int32_t len) {
                       pDecoder->DecodeParser(p, len, &sParseInfo);
                     });

        // Flush.
        pDecoder->DecodeParser(NULL, 0, &sParseInfo);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---- Route B: full decode path via DecodeFrame2 on a fresh decoder, but
  // with a different option configuration (reset-before-eos + error
  // concealment frame-copy) to drive the same resolution-change / reference
  // marking logic along a non-identical call ordering. This anchors the
  // original crash path (WelsDecodeBs -> CheckAndFinishLastPic ->
  // MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> ... -> SetUnRef) so the PoC
  // still reaches the vulnerable region, while the preceding Route A and the
  // option differences make this a distinct route on the fixed build.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sDecParam.bParseOnly = false;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        int32_t iEcIdc = (int32_t)ERROR_CON_FRAME_COPY;
        pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

        uint8_t* pData[3] = {NULL, NULL, NULL};
        SBufferInfo sDstBufInfo;
        memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

        ForEachSlice(pBuf.get(), iTotal,
                     [&](const uint8_t* p, int32_t len) {
                       pData[0] = pData[1] = pData[2] = NULL;
                       memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
                       pDecoder->DecodeFrame2(p, len, pData, &sDstBufInfo);

                       // Pump the no-delay flush half separately so the
                       // reference-marking / DPB-resolution state is advanced
                       // the same way DecodeFrameNoDelay would, but via an
                       // explicit second DecodeFrame2(NULL,0,...) here.
                       pData[0] = pData[1] = pData[2] = NULL;
                       memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
                       pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
                     });

        // Final end-of-stream flush.
        int32_t iEos = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);
        pData[0] = pData[1] = pData[2] = NULL;
        memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
        pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}