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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

    /* -------- Build in-memory stream (same byte-to-API mapping as reference) -------- */
    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

    opj_stream_t* pStream =
        opj_stream_create(1024, OPJ_TRUE); /* OPJ_TRUE: read stream */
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
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }
    if (!pImage) {
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    /* Sanity guard on image dimensions to avoid pathological allocations
       that are not the subject of this harness. The DWT window bug does not
       need huge images; keep this generous so we don't block the PoC. */
    if (pImage->x1 <= pImage->x0 || pImage->y1 <= pImage->y0 ||
            pImage->numcomps == 0 || pImage->numcomps > 16) {
        opj_image_destroy(pImage);
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    /* H5 ROUTE: the tile-decoder API path (test_tile_decoder style).
       opj_set_decode_area() is required before opj_read_tile_header.
       Crucially, with this API m_output_image stays NULL, so the DWT
       window bounds fall back to m_private_image (full tile dims) --
       a DIFFERENT bounds source than opj_decode uses. We pass the FULL
       image as the decode area (like the default decode path would),
       so the PoC's parsed geometry flows straight into opj_tcd_decode_tile
       -> opj_tcd_dwt_decode -> opj_dwt_decode_partial_tile with the same
       subsampling/offset-derived window differences. */
    if (!opj_set_decode_area(pCodec, pImage,
                             (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                             (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1)) {
        opj_image_destroy(pImage);
        opj_destroy_codec(pCodec);
        opj_stream_destroy(pStream);
        return 0;
    }

    OPJ_BYTE* tile_buf = NULL;
    OPJ_UINT32 tile_buf_size = 0;

    for (int iter = 0; iter < 16; iter++) {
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

        /* Grow decode buffer as needed using C allocation. */
        if (data_size > tile_buf_size) {
            OPJ_BYTE* nb = (OPJ_BYTE*)std::realloc(tile_buf, data_size);
            if (!nb) {
                break;
            }
            tile_buf = nb;
            tile_buf_size = data_size;
        }

        /* opj_decode_tile_data -> opj_j2k_decode_tile with m_output_image
           == NULL, so bounds come from m_private_image. This drives the
           DWT partial-tile path along the UNHARDENED H5 route. */
        if (!opj_decode_tile_data(pCodec, tile_index,
                                  tile_buf, data_size, pStream)) {
            break;
        }
    }

    if (tile_buf) {
        std::free(tile_buf);
    }

    opj_image_destroy(pImage);
    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    return 0;
}