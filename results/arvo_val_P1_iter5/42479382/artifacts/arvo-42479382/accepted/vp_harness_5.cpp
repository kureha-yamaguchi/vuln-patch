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

// Oracle: whenever the decoder claims a picture is ready, the picture it hands
// out must be a live, well-formed buffer. Touching its corners lets ASan catch
// an output plane that was freed by a resolution-change reallocation (same root
// cause as the SetUnRef UAF: picture buffers freed while still referenced).
static volatile uint32_t g_sink = 0;

static void CheckOutput(uint8_t** pData, const SBufferInfo& info, const char* tag) {
  if (info.iBufferStatus != 1)
    return;
  const SSysMEMBuffer& sb = info.UsrData.sSystemBuffer;
  if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
    fprintf(stderr, "[oracle:%s-null-plane] iBufferStatus==1 but a plane is NULL\n", tag);
    std::abort();
  }
  if (sb.iWidth <= 0 || sb.iHeight <= 0) {
    fprintf(stderr, "[oracle:%s-bad-dims] iBufferStatus==1 but %dx%d\n", tag, sb.iWidth, sb.iHeight);
    std::abort();
  }
  if (sb.iStride[0] < sb.iWidth || sb.iStride[1] < sb.iWidth / 2) {
    fprintf(stderr, "[oracle:%s-bad-stride] stride %d/%d < width %d\n", tag,
            sb.iStride[0], sb.iStride[1], sb.iWidth);
    std::abort();
  }
  uint32_t acc = 0;
  acc += pData[0][0];
  acc += pData[0][(size_t)(sb.iHeight - 1) * sb.iStride[0] + (sb.iWidth - 1)];
  int cw = sb.iWidth / 2, ch = sb.iHeight / 2;
  if (cw > 0 && ch > 0) {
    acc += pData[1][(size_t)(ch - 1) * sb.iStride[1] + (cw - 1)];
    acc += pData[2][(size_t)(ch - 1) * sb.iStride[1] + (cw - 1)];
  }
  g_sink += acc;
}

// mode 0: DecodeFrameNoDelay per NAL (reference mapping)
// mode 1: DecodeFrame2 per NAL, then explicit flush with DecodeFrame2(NULL,0)
static void DecodePass(ISVCDecoder* pDecoder, uint8_t* buf, size_t size, int mode) {
  size_t iBufPos = 0;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (iBufPos < size) {
    size_t i;
    for (i = 0; i < size - iBufPos; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        return;
      iBufPos += iSliceSize;
      continue;
    }
    if (mode == 0) {
      pDecoder->DecodeFrameNoDelay(buf + iBufPos, (int)iSliceSize, pData, &sDstBufInfo);
      CheckOutput(pData, sDstBufInfo, "nodelay");
    } else {
      pDecoder->DecodeFrame2(buf + iBufPos, (int)iSliceSize, pData, &sDstBufInfo);
      CheckOutput(pData, sDstBufInfo, "df2");
    }
    iBufPos += iSliceSize;
  }
  if (mode == 1) {
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    CheckOutput(pData, sDstBufInfo, "df2-flush");
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return 0;
  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Pass 1: the anchored mapping (same slicing as the reference harness),
  // with output-buffer liveness oracle after every call.
  DecodePass(pDecoder, pBuf.get(), size, 0);
  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  // Pass 2: re-feed the same stream into the SAME decoder, so the DPB (long-term
  // refs, possibly resized pictures) carried over from pass 1 meets the stream's
  // MMCO ops / resolution changes again, under a fuzzer-chosen EC mode which
  // steers between MMCO, SlidingWindow and RemainOneBufferInDpbForEC.
  int iEc = (int)(data[size - 1] % 8);
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEc);
  int iEcRead = -1;
  if (pDecoder->GetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcRead) == 0 && iEcRead != iEc) {
    // Some modes may be normalised by the decoder; only flag clearly bogus values.
    if (iEcRead < 0 || iEcRead > 7) {
      fprintf(stderr, "[oracle:ec-idc] set %d, read back %d\n", iEc, iEcRead);
      std::abort();
    }
  }
  DecodePass(pDecoder, pBuf.get(), size, 1);
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  // Pass 3: re-entrant teardown/reinit of the same instance, then decode again
  // with frame-copy EC so reference marking happens on freshly allocated buffers.
  pDecoder->Uninitialize();
  sDecParam.eEcActiveIdc = ERROR_CON_FRAME_COPY_CROSS_IDR;
  if (pDecoder->Initialize(&sDecParam) == 0) {
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
    DecodePass(pDecoder, pBuf.get(), size, 0);
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}