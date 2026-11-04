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

// Split buffer on start codes exactly like the reference harness and feed
// each chunk to DecodeFrameNoDelay. pBuf must have 4 trailing bytes 00 00 00 01.
static void FeedLikeReference(ISVCDecoder* pDecoder, uint8_t* pBuf, int32_t size,
                              bool bSignalEos) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iSliceSize;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL};
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  while (1) {
    if (iBufPos >= size) {
      if (bSignalEos) {
        int32_t iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      }
      break;
    }
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
           pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) return;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

static ISVCDecoder* MakeDecoder() {
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  int iLevelSetting = (int)WELS_LOG_QUIET;
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return NULL;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  return pDecoder;
}

static void KillDecoder(ISVCDecoder* pDecoder) {
  if (!pDecoder) return;
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

static void AppendBs(std::unique_ptr<uint8_t[]>& out, int32_t& outLen, int32_t& outCap,
                     const SFrameBSInfo& info) {
  for (int l = 0; l < info.iLayerNum; ++l) {
    const SLayerBSInfo& li = info.sLayerInfo[l];
    int32_t len = 0;
    for (int n = 0; n < li.iNalCount; ++n) len += li.pNalLengthInByte[n];
    if (len <= 0 || li.pBsBuf == NULL) continue;
    if (outLen + len + 4 > outCap) {
      int32_t newCap = (outLen + len + 4) * 2;
      uint8_t* nb = new uint8_t[newCap];
      if (outLen) memcpy(nb, out.get(), outLen);
      out.reset(nb);
      outCap = newCap;
    }
    memcpy(out.get() + outLen, li.pBsBuf, len);
    outLen += len;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1 << 20)) return 0;
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // ---- New route: encoder with long-term references produces MMCO-bearing stream ----
  int32_t encLen = 0, encCap = 0;
  std::unique_ptr<uint8_t[]> encBuf;
  {
    ISVCEncoder* pEnc = NULL;
    if (WelsCreateSVCEncoder(&pEnc) == 0 && pEnc) {
      int iTrace = (int)WELS_LOG_QUIET;
      pEnc->SetOption(ENCODER_OPTION_TRACE_LEVEL, &iTrace);
      SEncParamExt sParam;
      memset(&sParam, 0, sizeof(sParam));
      pEnc->GetDefaultParams(&sParam);
      const int W = 64, H = 64;
      sParam.iUsageType = CAMERA_VIDEO_REAL_TIME;
      sParam.iPicWidth = W;
      sParam.iPicHeight = H;
      sParam.iTargetBitrate = 500000;
      sParam.iRCMode = RC_OFF_MODE;
      sParam.fMaxFrameRate = 30.0f;
      sParam.iSpatialLayerNum = 1;
      sParam.iTemporalLayerNum = 1 + (data[0] & 1);
      sParam.bEnableLongTermReference = true;
      sParam.iLTRRefNum = 1 + ((data[0] >> 1) & 1);
      sParam.iLtrMarkPeriod = 1 + ((data[0] >> 2) & 3);
      sParam.iNumRefFrame = 0;
      sParam.iMultipleThreadIdc = 1;
      sParam.bEnableFrameSkip = false;
      sParam.sSpatialLayers[0].iVideoWidth = W;
      sParam.sSpatialLayers[0].iVideoHeight = H;
      sParam.sSpatialLayers[0].fFrameRate = 30.0f;
      sParam.sSpatialLayers[0].iSpatialBitrate = 500000;
      if (pEnc->InitializeExt(&sParam) == 0) {
        SFrameBSInfo sInfo;
        memset(&sInfo, 0, sizeof(sInfo));
        if (pEnc->EncodeParameterSets(&sInfo) == 0) AppendBs(encBuf, encLen, encCap, sInfo);
        std::unique_ptr<uint8_t[]> yuv(new uint8_t[W * H * 3 / 2]);
        const int kFrames = 4;
        for (int f = 0; f < kFrames; ++f) {
          for (int p = 0; p < W * H * 3 / 2; ++p)
            yuv[p] = data[(p + f * 7) % size] ^ (uint8_t)(f * 13);
          SSourcePicture pic;
          memset(&pic, 0, sizeof(pic));
          pic.iColorFormat = videoFormatI420;
          pic.iPicWidth = W;
          pic.iPicHeight = H;
          pic.iStride[0] = W;
          pic.iStride[1] = pic.iStride[2] = W / 2;
          pic.pData[0] = yuv.get();
          pic.pData[1] = yuv.get() + W * H;
          pic.pData[2] = yuv.get() + W * H + W * H / 4;
          pic.uiTimeStamp = f * 33;
          if (f == 2 && (data[0] & 0x10)) pEnc->ForceIntraFrame(true);
          memset(&sInfo, 0, sizeof(sInfo));
          if (pEnc->EncodeFrame(&pic, &sInfo) == 0 && sInfo.eFrameType != videoFrameTypeSkip)
            AppendBs(encBuf, encLen, encCap, sInfo);
        }
        pEnc->Uninitialize();
      }
      WelsDestroySVCEncoder(pEnc);
    }
  }

  // Decoder B: DPB populated with encoder long-term refs, then the fuzz NALs
  // (possibly changing resolution -> picture buffers reallocated while refs remain).
  if (encLen > 0) {
    memcpy(encBuf.get() + encLen, uiStartCode, 4);
    ISVCDecoder* pDecB = MakeDecoder();
    if (pDecB) {
      FeedLikeReference(pDecB, encBuf.get(), encLen, false);
      std::unique_ptr<uint8_t[]> copy(new uint8_t[size + 4]);
      memcpy(copy.get(), pBuf.get(), size + 4);
      FeedLikeReference(pDecB, copy.get(), (int32_t)size, true);
      KillDecoder(pDecB);
    }
  }

  // ---- Anchor: reference mapping on a fresh decoder ----
  ISVCDecoder* pDecoder = MakeDecoder();
  if (pDecoder) {
    FeedLikeReference(pDecoder, pBuf.get(), (int32_t)size, true);
    KillDecoder(pDecoder);
  }
  return 0;
}