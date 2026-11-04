#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20}; /* 'jP  ' */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the EXACT byte-to-API mapping of the reference harness: the whole
     * (data, size) buffer is the codestream, no length prefix, no re-encoding.
     * The format is sniffed from the first bytes exactly as upstream does. */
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

    /* Derive exploration parameters from a couple of input bytes WITHOUT
     * consuming them from the codestream (the stream still sees all of
     * (data, size)). This keeps the PoC valid while letting mutations steer
     * the resolution factor and tile index used below. */
    OPJ_UINT32 res_factor = 0;
    OPJ_UINT32 tile_index = 0;
    if (size >= 2) {
        res_factor = (OPJ_UINT32)(data[size - 1] & 0x7);  /* 0..7 */
        tile_index = (OPJ_UINT32)(data[size - 2] & 0x3);  /* 0..3 */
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

    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Sanity bounds on resolution factor: never request more levels than the
     * decoder could possibly have. Keeping it small still exercises the
     * partial-tile DWT path (opj_dwt_decode_partial_tile) because a non-zero
     * reduce factor shrinks the decoded window relative to the subband. */
    opj_set_decoded_resolution_factor(pCodec, res_factor);

    /* NEW ROUTE: instead of opj_decode() (whole-image path already covered),
     * drive the same bytes through the single-tile decode entry point.
     * opj_get_decoded_tile -> opj_j2k_get_tile -> opj_j2k_decode_tile ->
     * opj_tcd_decode_tile -> opj_tcd_dwt_decode -> opj_dwt_decode / 
     * opj_dwt_decode_partial_tile, reaching the touched region via a sibling
     * entry path that no accepted harness takes. */
    OPJ_BOOL ok = opj_get_decoded_tile(pCodec, pStream, pImage, tile_index);

    if (ok) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_image_destroy(pImage);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    return 0;
}