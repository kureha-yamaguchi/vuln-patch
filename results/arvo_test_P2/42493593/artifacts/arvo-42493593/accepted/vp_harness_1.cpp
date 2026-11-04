#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char * msg, void *)
{
    (void)msg;
}

static void WarningCallback(const char *, void *)
{
}

static void InfoCallback(const char *, void *)
{
}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    if (memFile->nCurPos >= memFile->nLength) {
        return -1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return -1;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += nBytes;
    return nBytes;
}

int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    return 0;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

/* mode 0: reference behaviour (window clamped to 1024x1024 at origin)
 * mode 1: shifted / shrunk sub-window (+ optional reduce) -> partial tile DWT
 * mode 2: opj_get_decoded_tile on tile 0 */
static void DecodeOnce(const uint8_t *buf, size_t len,
                       OPJ_CODEC_FORMAT eCodecFormat, int mode,
                       uint32_t seed)
{
    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return;
    }
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    opj_setup_decoder(pCodec, &parameters);

    opj_stream_t *pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }
    MemFile memFile;
    memFile.pabyData = buf;
    memFile.nLength = len;
    memFile.nCurPos = 0;
    opj_stream_set_user_data_length(pStream, len);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    opj_stream_set_user_data(pStream, &memFile, NULL);

    opj_image_t * psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        opj_image_destroy(psImage);
        return;
    }

    OPJ_UINT32 width = psImage->x1 - psImage->x0;
    OPJ_UINT32 height = psImage->y1 - psImage->y0;

    if (mode == 0) {
        OPJ_UINT32 wr = width > 1024 ? 1024 : width;
        OPJ_UINT32 hr = height > 1024 ? 1024 : height;
        if (opj_set_decode_area(pCodec, psImage,
                                (OPJ_INT32)psImage->x0, (OPJ_INT32)psImage->y0,
                                (OPJ_INT32)(psImage->x0 + wr),
                                (OPJ_INT32)(psImage->y0 + hr))) {
            (void)opj_decode(pCodec, pStream, psImage);
        }
    } else if (mode == 1) {
        if (width > 0 && height > 0) {
            OPJ_UINT32 reduce = (seed >> 24) % 3;
            if (reduce) {
                (void)opj_set_decoded_resolution_factor(pCodec, reduce);
            }
            OPJ_UINT32 xoff = (seed & 0xff) % width;
            OPJ_UINT32 yoff = ((seed >> 8) & 0xff) % height;
            OPJ_UINT32 ww = 1 + (((seed >> 16) & 0x3f) % (width - xoff));
            OPJ_UINT32 hh = 1 + (((seed >> 22) & 0x3f) % (height - yoff));
            if (ww > 1024) ww = 1024;
            if (hh > 1024) hh = 1024;
            if (opj_set_decode_area(pCodec, psImage,
                                    (OPJ_INT32)(psImage->x0 + xoff),
                                    (OPJ_INT32)(psImage->y0 + yoff),
                                    (OPJ_INT32)(psImage->x0 + xoff + ww),
                                    (OPJ_INT32)(psImage->y0 + yoff + hh))) {
                (void)opj_decode(pCodec, pStream, psImage);
            }
        }
    } else {
        if ((OPJ_UINT64)width * height <= (OPJ_UINT64)4096 * 4096) {
            (void)opj_get_decoded_tile(pCodec, pStream, psImage, 0);
        }
    }

    opj_end_decompress(pCodec, pStream);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    OPJ_CODEC_FORMAT eCodecFormat;
    if (len >= sizeof(jpc_header) &&
            memcmp(buf, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (len >= 4 + sizeof(jp2_box_jp) &&
               memcmp(buf + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    /* Derive a window seed from the input itself (no re-encoding). */
    uint32_t seed = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        seed = (seed ^ buf[i]) * 16777619u;
    }

    DecodeOnce(buf, len, eCodecFormat, 0, seed);
    DecodeOnce(buf, len, eCodecFormat, 1, seed);
    DecodeOnce(buf, len, eCodecFormat, 2, seed);
    return 0;
}