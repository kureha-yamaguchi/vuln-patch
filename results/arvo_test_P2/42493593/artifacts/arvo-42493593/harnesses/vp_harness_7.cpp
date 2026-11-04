#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void *pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    if (memFile->nCurPos >= memFile->nLength) {
        return (OPJ_SIZE_T)-1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return (OPJ_SIZE_T)-1;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = (size_t)nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void * pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += (size_t)nBytes;
    return nBytes;
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same byte-to-API mapping as the reference harness: the raw (data,size)
       buffer IS the codestream, format chosen by sniffing the header bytes. */
    OPJ_CODEC_FORMAT eCodecFormat;
    if (size >= sizeof(jpc_header) &&
            memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        eCodecFormat = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        eCodecFormat = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return 0;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);
    opj_stream_set_user_data(pStream, &memFile, NULL);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    /* NEW ROUTE: restrict the decode area to a sub-window so that the
       tile-based decode path drives opj_dwt_decode_partial_tile, then use
       the TILE API (opj_read_tile_header / opj_decode_tile_data) which is a
       different public entry point into opj_j2k_decode_tile ->
       opj_tcd_decode_tile -> opj_tcd_dwt_decode than opj_decode. */
    if (pImage) {
        /* Pick a shrunken window derived from the image bounds so the
           partial-tile DWT path (the fix region) is exercised. */
        OPJ_INT32 x0 = (OPJ_INT32)pImage->x0;
        OPJ_INT32 y0 = (OPJ_INT32)pImage->y0;
        OPJ_INT32 x1 = (OPJ_INT32)pImage->x1;
        OPJ_INT32 y1 = (OPJ_INT32)pImage->y1;

        OPJ_INT32 mx0 = x0;
        OPJ_INT32 my0 = y0;
        OPJ_INT32 mx1 = x1;
        OPJ_INT32 my1 = y1;
        if (x1 > x0 + 1) {
            mx0 = x0 + 1;
        }
        if (y1 > y0 + 1) {
            my0 = y0 + 1;
        }
        /* Request a tiny region so decode is partial (window of interest). */
        opj_set_decode_area(pCodec, pImage, mx0, my0, mx1, my1);
    }

    /* Iterate the tile decode loop via the public tile API. */
    for (int iter = 0; iter < 16; ++iter) {
        OPJ_INT32 tile_x0 = 0, tile_y0 = 0, tile_x1 = 0, tile_y1 = 0;
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &tile_index, &data_size,
                                  &tile_x0, &tile_y0, &tile_x1, &tile_y1,
                                  &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }

        /* opj_decode_tile_data runs the full tile pipeline (T2/T1/DWT),
           reaching opj_tcd_decode_tile -> opj_tcd_dwt_decode ->
           opj_dwt_decode_partial_tile for the restricted decode area. */
        OPJ_BYTE* tileBuf = NULL;
        OPJ_UINT32 bufSize = data_size;
        if (bufSize == 0) {
            bufSize = 1;
        }
        tileBuf = (OPJ_BYTE*)malloc(bufSize);
        if (!tileBuf) {
            break;
        }

        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index,
                                           tileBuf, bufSize, pStream);
        free(tileBuf);
        if (!ok) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    if (pImage) {
        opj_image_destroy(pImage);
    }

    return 0;
}