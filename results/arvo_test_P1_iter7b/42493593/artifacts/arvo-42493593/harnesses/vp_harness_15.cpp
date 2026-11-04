#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "openjpeg.h"

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes, void *pUserData)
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
    /* Same codec detection / byte-to-API mapping as the reference harness:
       feed (data, size) unchanged to the in-memory stream. */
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

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        return 0;
    }
    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        opj_stream_destroy(pStream);
        return 0;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        if (pImage) opj_image_destroy(pImage);
        return 0;
    }
    if (!pImage) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    /* NEW ROUTE: use the tile-decoder API (opj_read_tile_header +
       opj_decode_tile_data) rather than opj_decode. This reaches
       opj_j2k_decode_tile with m_output_image == NULL, so the DWT window
       bounds come from m_private_image (full tile dims) — a different bounds
       source (H4/H5) feeding the same opj_tcd_decode_tile -> DWT geometry. */

    /* Restrict the intersecting-tile set over the full image region, so the
       library still walks the tile decode path. Use the image extents the
       library parsed from SIZ. */
    opj_set_decode_area(pCodec, pImage,
                        (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                        (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);

    /* Iterate the tile headers / tile data decode a bounded number of times. */
    int iter = 0;
    for (;;) {
        OPJ_UINT32 tile_index = 0;
        OPJ_UINT32 data_size = 0;
        OPJ_INT32 tx0 = 0, ty0 = 0, tx1 = 0, ty1 = 0;
        OPJ_UINT32 nb_comps = 0;
        OPJ_BOOL go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream, &tile_index, &data_size,
                                  &tx0, &ty0, &tx1, &ty1, &nb_comps, &go_on)) {
            break;
        }
        if (!go_on) {
            break;
        }

        /* Guard against absurd allocation sizes the library may report. */
        if (data_size == 0 || data_size > (OPJ_UINT32)(64u * 1024u * 1024u)) {
            break;
        }

        OPJ_BYTE* tile_buf = (OPJ_BYTE*)std::malloc(data_size);
        if (!tile_buf) {
            break;
        }

        /* This drives opj_j2k_decode_tile -> opj_tcd_decode_tile ->
           opj_tcd_dwt_decode -> (partial) DWT with m_output_image == NULL. */
        OPJ_BOOL ok = opj_decode_tile_data(pCodec, tile_index,
                                           tile_buf, data_size, pStream);
        std::free(tile_buf);

        if (!ok) {
            break;
        }

        if (++iter > 16) {
            break;
        }
    }

    opj_end_decompress(pCodec, pStream);

    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    opj_image_destroy(pImage);
    return 0;
}