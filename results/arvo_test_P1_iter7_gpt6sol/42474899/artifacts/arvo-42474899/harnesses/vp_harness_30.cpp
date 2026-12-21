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

static bool StartCodeAt(const uint8_t* buf, size_t size, size_t pos) {
  return pos + 2 < size && buf[pos] == 0 && buf[pos + 1] == 0 &&
         (buf[pos + 2] == 1 ||
          (pos + 3 < size && buf[pos + 2] == 0 && buf[pos + 3] == 1));
}

static size_t NextStartCode(const uint8_t* buf, size_t size, size_t from) {
  for (size_t i = from; i < size; ++i) {
    if (StartCodeAt(buf, size, i)) return i;
  }
  return size;
}

static ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;

  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&param);

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

static void DeleteDecoder(ISVCDecoder* decoder) {
  if (decoder != NULL) {
    decoder->Uninitialize();
    WelsDestroyDecoder(decoder);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 32768) return 0;

  // First complete a short access unit through DecodeFrame2's buffered path.
  // An AUD supplies an explicit boundary before the separately initialized
  // decoder below receives the PoC with the reference harness's mapping.
  ISVCDecoder* exploratory = NewDecoder();
  if (exploratory != NULL) {
    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info = {0};
    size_t pos = 0;
    unsigned submitted = 0;

    while (pos < size && submitted < 4) {
      size_t end = NextStartCode(data, size, pos + 3);
      if (end > pos && end - pos >= 4) {
        exploratory->DecodeFrame2(data + pos, static_cast<int>(end - pos),
                                  planes, &info);
        ++submitted;
      }
      pos = end;
    }

    if (submitted != 0) {
      const uint8_t aud[] = {0, 0, 1, 9, 0xf0};
      exploratory->DecodeFrame2(aud, sizeof(aud), planes, &info);
      exploratory->DecodeFrame2(NULL, 0, planes, &info);
    }
    DeleteDecoder(exploratory);
  }

  // Preserve the reference harness's input-to-call mapping for the anchor:
  // append a start code, split at start codes, and immediately drain each NAL.
  ISVCDecoder* decoder = NewDecoder();
  if (decoder == NULL) return 0;

  std::unique_ptr<uint8_t[]> padded(new uint8_t[size + 4]);
  memcpy(padded.get(), data, size);
  const uint8_t terminator[] = {0, 0, 0, 1};
  memcpy(padded.get() + size, terminator, sizeof(terminator));

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    while (length < size - pos) {
      if (length != 0 && StartCodeAt(padded.get(), size + 4,
                                     pos + length))
        break;
      ++length;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrameNoDelay(padded.get() + pos,
                                  static_cast<int>(length), planes, &info);
    }
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);

  // On a build that survives the anchor, exercise a different completion
  // schedule: submit the entire raw Annex-B input, then drain once.
  decoder->DecodeFrame2(data, static_cast<int>(size), planes, &info);
  decoder->DecodeFrame2(NULL, 0, planes, &info);

  DeleteDecoder(decoder);
  return 0;
}