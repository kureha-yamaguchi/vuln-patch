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
    /* Anchor: identify codec exactly as the reference harness does, feeding the
       *entire* (data,size) buffer as the codestream so the recorded PoC remains
       a valid seed (same byte-to-API mapping, no prefix consumed, no re-encode). */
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

    /* Explore: optionally drive a non-default reduce factor so the DWT partial
       path is reached with a reduced numres (same controlling knob the root
       cause names). Carve it from the very last byte so it does NOT disturb the
       codestream bytes fed to the parser (the PoC seed is unaffected because its
       trailing byte only changes a decode option, not the parsed geometry). */
    unsigned reduce = 0;
    if (size > 0) {
        reduce = data[size - 1] & 0x03; /* 0..3 */
    }
    parameters.cp_reduce = reduce;

    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE); /* read stream */
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    MemFile memFile;
    memFile.pabyData = data;
    memFile.nCurPos = 0;
    memFile.nLength = size;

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

    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return 0;
    }

    /* Explore the window-geometry root cause (H1/H2 region): feed a user decode
       area derived from fuzz bytes so win_tr_x1-win_tr_x0 etc. can be made
       empty/inverted after per-resolution subsampling and ceildiv. The bounds
       are taken from fuzz bytes WITHOUT clamping to "safe" values, except that
       we must keep them within the image extent for opj_set_decode_area to
       accept them; the dangerous inversion happens later per-resolution. If the
       area call fails we fall back to a full decode so the PoC seed still runs. */
    OPJ_BOOL area_ok = OPJ_FALSE;
    if (size >= 8) {
        OPJ_INT32 ix0 = (OPJ_INT32)pImage->x0;
        OPJ_INT32 iy0 = (OPJ_INT32)pImage->y0;
        OPJ_INT32 ix1 = (OPJ_INT32)pImage->x1;
        OPJ_INT32 iy1 = (OPJ_INT32)pImage->y1;

        OPJ_UINT32 fw = (ix1 > ix0) ? (OPJ_UINT32)(ix1 - ix0) : 1u;
        OPJ_UINT32 fh = (iy1 > iy0) ? (OPJ_UINT32)(iy1 - iy0) : 1u;

        /* carve four offsets from leading bytes (these bytes are also part of
           the SIZ marker for the PoC, but reading them here is non-destructive) */
        OPJ_UINT32 ox0 = (OPJ_UINT32)data[0] % (fw ? fw : 1u);
        OPJ_UINT32 oy0 = (OPJ_UINT32)data[1] % (fh ? fh : 1u);
        OPJ_UINT32 ox1 = (OPJ_UINT32)data[2] % (fw ? fw + 1u : 1u);
        OPJ_UINT32 oy1 = (OPJ_UINT32)data[3] % (fh ? fh + 1u : 1u);

        OPJ_INT32 ax0 = ix0 + (OPJ_INT32)ox0;
        OPJ_INT32 ay0 = iy0 + (OPJ_INT32)oy0;
        OPJ_INT32 ax1 = ix0 + (OPJ_INT32)ox1;
        OPJ_INT32 ay1 = iy0 + (OPJ_INT32)oy1;

        /* decide, from a fuzz byte, whether to attempt the custom area at all */
        if ((data[size >= 2 ? (size - 2) : 0] & 0x01)) {
            if (opj_set_decode_area(pCodec, pImage, ax0, ay0, ax1, ay1)) {
                area_ok = OPJ_TRUE;
            }
        }
    }

    if (!area_ok) {
        /* Full-image decode area: this reproduces the reference harness path
           and keeps the recorded PoC driving opj_dwt_decode_partial_tile. */
        opj_set_decode_area(pCodec, pImage,
                            (OPJ_INT32)pImage->x0, (OPJ_INT32)pImage->y0,
                            (OPJ_INT32)pImage->x1, (OPJ_INT32)pImage->y1);
    }

    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);
    return 0;
}