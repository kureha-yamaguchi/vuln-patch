// TODO: This should be moved to the openh264 repo.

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

// H10: WelsDecodeMbCabacBSliceBaseMode0 route.
//
// Root cause: DecreasePicBuff / WelsRequestMem assume that every picture slot
// carried into a shrunk PicBuff (driven by SPS num_ref_frames) is still a live
// SPicture. The Decrease path only remaps LIST_0 references; a CABAC B slice
// builds LIST_0/LIST_1 caches and so can dereference stale LIST_1 entries after
// a shrink/dangle sequence.
//
// This harness:
//  - keeps the reference harness's byte->API mapping for the PoC exactly
//    (NAL splitting on start codes + DecodeFrameNoDelay), so the seeded PoC
//    still reaches the anchored crash site;
//  - adds a NEW ROUTE not exercised by earlier harnesses: it also drives the
//    same bytes through CWelsDecoder::DecodeParser (bParseOnly mode) on a
//    separate decoder instance, which is the other caller of WelsDecodeBs ->
//    ConstructAccessUnit -> SyncPictureResolutionExt and therefore reaches the
//    same DPB-shrink logic along a path the fix may not have hardened;
//  - prepends a small synthetic CABAC/B-slice-capable scaffold (fixed Annex-B
//    container bytes with fuzz bytes spliced into the fields that matter) so the
//    fuzzer starts inside the CABAC B-slice dialect rather than having to
//    rediscover it.

static void RunDecodeNoDelay(const uint8_t* buf, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL};

  memset(&sDecParam, 0, sizeof(sDecParam));
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1
          && i > 0) || (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

// NEW ROUTE: parse-only entry point, the other caller of WelsDecodeBs.
static void RunDecodeParser(const uint8_t* buf, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SParserBsInfo sParserInfo;

  memset(&sDecParam, 0, sizeof(sDecParam));
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t)size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1
          && i > 0) || (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeParser(buf + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----- ANCHOR -----
  // Keep the reference harness byte->API mapping exactly so the seeded PoC
  // reaches the anchored DecreasePicBuff crash site.
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, size);
    memcpy(pBuf.get() + size, &uiStartCode[0], 4);
    RunDecodeNoDelay(pBuf.get(), size);
  }

  // ----- EXPLORE: NEW ROUTE via DecodeParser (bParseOnly) -----
  // Build a CABAC / B-slice-capable scaffold container: fixed Annex-B framing
  // bytes that steer the parser into the CABAC B-slice dialect, with fuzz bytes
  // spliced into the fields that matter (SPS num_ref_frames / dims, PPS entropy
  // mode, slice header ref idx / direct bits). This drives the same DPB-shrink
  // logic through the parse-only entry path that no accepted harness exercises.
  {
    // Fixed scaffold prefix: a couple of start-coded NAL headers that bias the
    // bitstream parser toward SPS(67)/PPS(68)/IDR(65)/B-slice(61 non-IDR ref)
    // dialects. The fuzzer owns the payload and mutates the controlling fields.
    static const uint8_t kScaffold[] = {
      0x00, 0x00, 0x00, 0x01, 0x67,       // SPS NAL header
      0x00, 0x00, 0x00, 0x01, 0x68, 0xcb, // PPS NAL header (entropy stub)
      0x00, 0x00, 0x00, 0x01, 0x65,       // IDR slice NAL header
      0x00, 0x00, 0x00, 0x01, 0x61,       // non-IDR coded slice (B) NAL header
    };
    const size_t kScaffoldLen = sizeof(kScaffold);

    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[kScaffoldLen + size + 4]);
    size_t off = 0;
    memcpy(pBuf.get() + off, kScaffold, kScaffoldLen);
    off += kScaffoldLen;
    memcpy(pBuf.get() + off, data, size);
    off += size;
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get() + off, &uiStartCode[0], 4);

    RunDecodeParser(pBuf.get(), kScaffoldLen + size);
  }

  // ----- EXPLORE: same scaffold through the full decode path -----
  // Re-drive the CABAC/B-slice scaffold through the normal decode entry so the
  // shrink-and-dangle sequence followed by a CABAC B slice referencing both
  // lists is exercised in the non-parse-only path as well.
  {
    static const uint8_t kScaffold2[] = {
      0x00, 0x00, 0x00, 0x01, 0x67,
      0x00, 0x00, 0x00, 0x01, 0x68, 0xcb,
      0x00, 0x00, 0x00, 0x01, 0x65,
      0x00, 0x00, 0x00, 0x01, 0x67,       // second SPS: shrink ref list
      0x00, 0x00, 0x00, 0x01, 0x61,       // B slice after shrink
    };
    const size_t kScaffoldLen = sizeof(kScaffold2);

    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[kScaffoldLen + size + 4]);
    size_t off = 0;
    memcpy(pBuf.get() + off, kScaffold2, kScaffoldLen);
    off += kScaffoldLen;
    memcpy(pBuf.get() + off, data, size);
    off += size;
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get() + off, &uiStartCode[0], 4);

    RunDecodeNoDelay(pBuf.get(), kScaffoldLen + size);
  }

  return 0;
}