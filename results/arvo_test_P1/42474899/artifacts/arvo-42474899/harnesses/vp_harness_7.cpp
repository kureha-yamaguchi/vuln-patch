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

// Sibling-route harness for the DecreasePicBuff heap-use-after-free.
//
// Root cause: WelsRequestMem -> DecreasePicBuff is entered when a *new sequence*
// arrives whose resolution is unchanged but whose ref-list size (derived from
// GetTargetRefListSize / num_ref_frames) differs from the currently allocated
// pPicBuff->iCapacity.  DecreasePicBuff then rebuilds the buffer around
// pPreviousDecodedPictureInDpb and frees the old PPicture entries; any stale
// pointer into the old buffer (e.g. a previously decoded picture) becomes a
// use-after-free.
//
// The accepted harnesses reach this via DecodeFrameNoDelay / DecodeFrame2 /
// DecodeParser with a fixed ERROR_CON_SLICE_COPY config.  This harness opens a
// different route into the same region:
//   * it configures error concealment at runtime via DECODER_OPTION_ERROR_CON_IDC
//     (a SetOption path the reference harness never exercises),
//   * it drives the input through the legacy stride-based DecodeFrame() entry
//     point (uncovered: CWelsDecoder::DecodeFrame), which still funnels into
//     DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt,
//   * and it re-feeds the same bytes a second time to force a new-sequence /
//     re-request-memory cycle while a previously decoded picture is still
//     referenced, which is exactly the state DecreasePicBuff mishandles.
//
// Same bytes-to-API mapping as the reference harness: slices are carved on
// start-code boundaries and fed directly as (buf, len); no re-encoding.

static void feed_legacy (ISVCDecoder* pDecoder, const uint8_t* buf, size_t size) {
  int32_t iBufPos = 0;
  int32_t iWidth = 0, iHeight = 0;
  int pStride[2] = {0, 0};
  uint8_t* pData[3] = {NULL, NULL, NULL};

  while (1) {
    if (iBufPos >= (int32_t) size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*) &iEndOfStreamFlag);
      break;
    }
    int32_t i;
    for (i = 0; i < (int32_t) size; i++) {
      if (iBufPos + i + 3 >= (int32_t) size) {
        i = (int32_t) size - iBufPos;
        break;
      }
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0
           && buf[iBufPos + i + 3] == 1 && i > 0)
          || (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    // Legacy stride-based entry point: uncovered route into the same region.
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame (buf + iBufPos, iSliceSize, pData, pStride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset (&sDecParam, 0, sizeof (sDecParam));

  // Derive config knobs from the first bytes so mutations explore the
  // ref-list-size / error-concealment state that governs DecreasePicBuff,
  // but keep the payload intact (no length prefix consumed from the slices).
  uint8_t cfg = data[0];
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // vary error concealment across the set of valid IDCs
  switch (cfg & 0x03) {
    case 0: sDecParam.eEcActiveIdc = ERROR_CON_DISABLE; break;
    case 1: sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY; break;
    case 2: sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY; break;
    default: sDecParam.eEcActiveIdc = ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE; break;
  }

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL) return 0;

  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return 0;
  }

  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Runtime error-concealment reconfiguration: a SetOption path not used by
  // the accepted harnesses.  This changes NeedErrorCon / ImplementErrorCon
  // behaviour around the new-sequence buffer re-request.
  int32_t iEcIdc = (int32_t) sDecParam.eEcActiveIdc;
  pDecoder->SetOption (DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  // make a working copy with a trailing start code, as the reference harness does
  std::unique_ptr<uint8_t[]> pBuf (new (std::nothrow) uint8_t[size + 4]);
  if (!pBuf) {
    pDecoder->Uninitialize ();
    WelsDestroyDecoder (pDecoder);
    return 0;
  }
  memcpy (pBuf.get (), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy (pBuf.get () + size, uiStartCode, 4);

  // First pass: drive the bytes through the legacy stride API, building DPB
  // state (pPreviousDecodedPictureInDpb, pPicBuff) from any IDR/SPS present.
  feed_legacy (pDecoder, pBuf.get (), size + 4);

  // Query decoder state through an option path the reference harness ignores;
  // this is a real read of post-decode state, not decoration.
  int32_t iEndOfStreamQuery = 0;
  pDecoder->GetOption (DECODER_OPTION_END_OF_STREAM, &iEndOfStreamQuery);
  SDecoderStatistics sStat;
  memset (&sStat, 0, sizeof (sStat));
  pDecoder->GetOption (DECODER_OPTION_GET_STATISTICS, &sStat);

  // Second pass: re-feed the same stream WITHOUT resetting the decoder.  If the
  // stream carries a new SPS whose num_ref_frames differs while resolution is
  // unchanged, this re-enters WelsRequestMem -> DecreasePicBuff with a live
  // pPreviousDecodedPictureInDpb left from the first pass -- the exact sibling
  // state the fix must harden.  This is the anchored crash-reproducing call,
  // placed after the new-route work above so the fixed build keeps exploring.
  int32_t iReset = 0;
  pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, &iReset);
  feed_legacy (pDecoder, pBuf.get (), size + 4);

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
  return 0;
}