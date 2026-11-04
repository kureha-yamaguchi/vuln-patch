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

/*
 * H3 route: drive the SAME raw J2K codestream bytes (the PoC and its mutations)
 * into opj_get_decoded_tile() -> opj_j2k_get_tile() -> opj_j2k_decode_one_tile()
 * -> opj_j2k_decode_tile() -> opj_tcd_decode_tile() -> opj_tcd_dwt_decode()
 * -> opj_dwt_decode()/opj_dwt_decode_partial_tile().
 *
 * This is a NEW public entry point (opj_get_decoded_tile) not used by the
 * accepted set (which uses opj_decode). It picks m_private_image bounds / a
 * single tile decode, exercising the full-tile vs partial-tile window geometry
 * through a different bounds source than opj_decode.
 *
 * We keep the PoC's bytes-to-API mapping intact: the fuzz input is passed as
 * the raw codestream to the memory stream, exactly as the reference harness
 * does. The fuzzer owns SIZ XTsiz/YTsiz (tile grid), subsampling, and COD
 * resolution count via its mutations.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < sizeof(jpc_header)) {
        return 0;
    }
    /* Only handle raw J2K codestreams (the PoC starts with ff 4f). */
    if (memcmp(data, jpc_header, sizeof(jpc_header)) != 0) {
        return 0;
    }

    /* Carve a tile index from the trailing byte so the fuzzer controls which
     * tile is requested; give it the whole range (no clamp). When the tile
     * grid is >1 (multi-tile), opj_get_decoded_tile selects a specific tile
     * and reaches opj_j2k_decode_one_tile -> the general DWT path. */
    OPJ_UINT32 tile_index = (OPJ_UINT32)data[size - 1];

    opj_codec_t* pCodec = opj_create_decompress(OPJ_CODEC_J2K);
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

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos  = 0;
    memFile.nLength  = size;

    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, size);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) {
            opj_image_destroy(pImage);
        }
        return 0;
    }

    /* NEW ROUTE: opj_get_decoded_tile() instead of opj_decode().
     * This reaches opj_j2k_get_tile -> opj_j2k_decode_one_tile, a path the
     * accepted set does not take. The requested tile index comes from the
     * fuzz bytes, so multi-tile geometries drive a specific tile through the
     * general (non-whole-tile) DWT path and into opj_dwt_decode /
     * opj_dwt_decode_partial_tile with un-reconciled window geometry. */
    if (opj_get_decoded_tile(pCodec, pStream, pImage, tile_index)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}