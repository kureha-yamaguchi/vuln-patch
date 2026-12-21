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

static bool ConfigureEncoder(ISVCEncoder* encoder, int refs) {
  SEncParamExt param = {};
  if (encoder->GetDefaultParams(&param) != 0)
    return false;

  param.iPicWidth = 16;
  param.iPicHeight = 16;
  param.iTargetBitrate = 64000;
  param.fMaxFrameRate = 30.0f;
  param.iTemporalLayerNum = 1;
  param.iSpatialLayerNum = 1;
  param.iNumRefFrame = refs;
  param.sSpatialLayers[0].iVideoWidth = 16;
  param.sSpatialLayers[0].iVideoHeight = 16;
  param.sSpatialLayers[0].fFrameRate = 30.0f;
  param.sSpatialLayers[0].iSpatialBitrate = 64000;
  return encoder->InitializeExt(&param) == 0;
}

static void EncodeAndDecode(ISVCEncoder* encoder, ISVCDecoder* decoder,
                            const uint8_t* data, size_t size, int frameIndex) {
  uint8_t pixels[16 * 16 * 3 / 2];
  for (size_t i = 0; i < sizeof(pixels); ++i)
    pixels[i] = data[(i + static_cast<size_t>(frameIndex) * 31) % size];

  SSourcePicture picture = {};
  picture.iColorFormat = videoFormatI420;
  picture.iPicWidth = 16;
  picture.iPicHeight = 16;
  picture.iStride[0] = 16;
  picture.iStride[1] = 8;
  picture.iStride[2] = 8;
  picture.pData[0] = pixels;
  picture.pData[1] = pixels + 256;
  picture.pData[2] = pixels + 320;

  SFrameBSInfo bitstream = {};
  if (encoder->EncodeFrame(&picture, &bitstream) != 0)
    return;

  const int layerCapacity =
      static_cast<int>(sizeof(bitstream.sLayerInfo) /
                       sizeof(bitstream.sLayerInfo[0]));
  if (bitstream.iLayerNum < 0 || bitstream.iLayerNum > layerCapacity)
    return;

  for (int layer = 0; layer < bitstream.iLayerNum; ++layer) {
    const SLayerBSInfo& output = bitstream.sLayerInfo[layer];
    if (!output.pBsBuf || output.iNalCount <= 0 || output.iNalCount > 64 ||
        !output.pNalLengthInByte)
      continue;

    int length = 0;
    for (int nal = 0; nal < output.iNalCount; ++nal) {
      const int nalLength = output.pNalLengthInByte[nal];
      if (nalLength <= 0 || nalLength > 65536 - length) {
        length = 0;
        break;
      }
      length += nalLength;
    }
    if (length == 0)
      continue;

    uint8_t* decoded[3] = {NULL, NULL, NULL};
    SBufferInfo info = {};
    info.uiInBsTimeStamp = static_cast<unsigned long long>(frameIndex + 1);
    decoder->DecodeFrameNoDelay(output.pBsBuf, length, decoded, &info);
  }
}

static void ExerciseSameResolutionShrink(const uint8_t* data, size_t size) {
  if (size <= 39)
    return;

  // These are the complete, unmasked fuzz-byte values. The encoder decides
  // whether either reference count is valid; the harness does not clamp them.
  const int oldRefs = data[39];
  const int newRefs = data[2];
  if (oldRefs <= newRefs)
    return;

  ISVCEncoder* encoder = NULL;
  if (WelsCreateSVCEncoder(&encoder) != 0 || !encoder)
    return;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) {
    WelsDestroySVCEncoder(encoder);
    return;
  }

  SDecodingParam decParam = {};
  decParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  decParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&decParam) == 0) {
    int traceLevel = static_cast<int>(WELS_LOG_QUIET);
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &traceLevel);

    if (ConfigureEncoder(encoder, oldRefs)) {
      // Populate and advance the picture queue before requesting a smaller
      // queue at the same dimensions with a new SPS and IDR.
      const int pictures = 8 + (data[37] & 7);
      for (int i = 0; i < pictures; ++i)
        EncodeAndDecode(encoder, decoder, data, size, i);

      encoder->Uninitialize();
      if (ConfigureEncoder(encoder, newRefs)) {
        for (int i = 0; i < 3; ++i)
          EncodeAndDecode(encoder, decoder, data, size, pictures + i);
        encoder->Uninitialize();
      }
    }
    decoder->Uninitialize();
  }

  WelsDestroyDecoder(decoder);
  WelsDestroySVCEncoder(encoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536)
    return 0;

  // Run the independently generated, equal-dimension shrink before the
  // recorded input: the latter can crash on the vulnerable checkout.
  if (size != 0)
    ExerciseSameResolutionShrink(data, size);

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder)
    return 0;

  SDecodingParam decParam = {};
  decParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  decParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&decParam) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }

  int traceLevel = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &traceLevel);

  // Preserve the reference target's Annex-B bytes-to-call mapping, including
  // its appended start code and per-NAL DecodeFrameNoDelay submissions.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size)
    memcpy(buffer.get(), data, size);
  const uint8_t startCode[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, startCode, sizeof(startCode));

  SBufferInfo info = {};
  uint8_t* decoded[3] = {NULL, NULL, NULL};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; position + length < size; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          ((p[2] == 0 && p[3] == 1) || p[2] == 1))
        break;
    }

    if (length == 0)
      break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(length), decoded, &info);
    position += length;
  }

  int endOfStream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &endOfStream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}