#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char *msg, void *) { (void)msg; }
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

static opj_codec_t* MakeCodec(OPJ_CODEC_FORMAT fmt)
{
    opj_codec_t* pCodec = opj_create_decompress(fmt);
    if (!pCodec) return NULL;
    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    opj_setup_decoder(pCodec, &parameters);
    return pCodec;
}

static opj_stream_t* MakeStream(MemFile* memFile, size_t len)
{
    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) return NULL;
    opj_stream_set_user_data(pStream, memFile, NULL);
    opj_stream_set_user_data_length(pStream, len);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    return pStream;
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

    /* ---- Route 1 (H5): tile-decoder API, m_output_image == NULL ---- */
    {
        MemFile memFile;
        memFile.pabyData = buf;
        memFile.nCurPos = 0;
        memFile.nLength = len;

        opj_codec_t* pCodec = MakeCodec(eCodecFormat);
        if (pCodec) {
            opj_stream_t* pStream = MakeStream(&memFile, len);
            if (pStream) {
                opj_image_t* pImage = NULL;
                if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                    /* Use full image as decode area so set_decode_area
                       succeeds; m_output_image stays NULL because we
                       drive the tile-reader API below. */
                    opj_set_decode_area(pCodec, pImage,
                                        (OPJ_INT32)pImage->x0,
                                        (OPJ_INT32)pImage->y0,
                                        (OPJ_INT32)pImage->x1,
                                        (OPJ_INT32)pImage->y1);

                    OPJ_BYTE* tile_buf = NULL;
                    OPJ_UINT32 tile_buf_size = 0;
                    int iterations = 0;
                    for (;;) {
                        OPJ_UINT32 tile_index = 0;
                        OPJ_UINT32 data_size = 0;
                        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
                        OPJ_UINT32 nb_comps = 0;
                        OPJ_BOOL go_on = OPJ_FALSE;

                        if (!opj_read_tile_header(pCodec, pStream,
                                                  &tile_index, &data_size,
                                                  &tx0, &ty0, &tx1, &ty1,
                                                  &nb_comps, &go_on)) {
                            break;
                        }
                        if (!go_on) {
                            break;
                        }
                        if (data_size > tile_buf_size) {
                            OPJ_BYTE* nb =
                                (OPJ_BYTE*)malloc(data_size);
                            if (!nb) {
                                break;
                            }
                            if (tile_buf) {
                                free(tile_buf);
                            }
                            tile_buf = nb;
                            tile_buf_size = data_size;
                        }
                        if (!opj_decode_tile_data(pCodec, tile_index,
                                                  tile_buf, data_size,
                                                  pStream)) {
                            break;
                        }
                        if (++iterations > 64) {
                            break;
                        }
                    }

                    if (tile_buf) {
                        free(tile_buf);
                    }
                }
                if (pImage) {
                    opj_image_destroy(pImage);
                }
                opj_stream_destroy(pStream);
            }
            opj_destroy_codec(pCodec);
        }
    }

    /* ---- Route 2: reference opj_decode path (anchors the PoC) ---- */
    {
        MemFile memFile;
        memFile.pabyData = buf;
        memFile.nCurPos = 0;
        memFile.nLength = len;

        opj_codec_t* pCodec = MakeCodec(eCodecFormat);
        if (pCodec) {
            opj_stream_t* pStream = MakeStream(&memFile, len);
            if (pStream) {
                opj_image_t* pImage = NULL;
                if (opj_read_header(pStream, pCodec, &pImage) && pImage) {
                    if (opj_set_decode_area(pCodec, pImage, 0, 0, 0, 0) &&
                        opj_decode(pCodec, pStream, pImage)) {
                        opj_end_decompress(pCodec, pStream);
                    }
                }
                if (pImage) {
                    opj_image_destroy(pImage);
                }
                opj_stream_destroy(pStream);
            }
            opj_destroy_codec(pCodec);
        }
    }

    return 0;
}