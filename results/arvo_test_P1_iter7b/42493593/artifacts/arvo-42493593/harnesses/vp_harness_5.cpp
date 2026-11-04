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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* We need the codestream bytes plus a small header carving region for the
       decode-area bounds. Keep the main payload mapping identical to the
       reference harness: the whole (data,size) becomes the J2K codestream.
       The PoC begins with 0xff 0x4f (SOC), so it maps straight through. */
    if (size < 16) {
        return 0;
    }

    /* Only drive the raw J2K codestream path (H4 is about the J2K tile path). */
    if (memcmp(data, jpc_header, sizeof(jpc_header)) != 0) {
        return 0;
    }

    /* Carve decode-area bounds from the TAIL of the buffer so the leading
       codestream (which the fuzzer mutates from the PoC) stays intact. These
       user-chosen bounds flow into opj_set_decode_area and from there into
       m_output_image / m_private_image and down to opj_tcd_decode_tile's
       decoded_x0..y1. We intentionally do NOT clamp them: an inverted or
       empty window after subsampling/ceildiv is exactly the condition that
       violates the DWT window assumption. */
    OPJ_INT32 da_x0, da_y0, da_x1, da_y1;
    {
        const uint8_t *tail = data + size - 16;
        OPJ_UINT32 u;
        memcpy(&u, tail +  0, 4); da_x0 = (OPJ_INT32)u;
        memcpy(&u, tail +  4, 4); da_y0 = (OPJ_INT32)u;
        memcpy(&u, tail +  8, 4); da_x1 = (OPJ_INT32)u;
        memcpy(&u, tail + 12, 4); da_y1 = (OPJ_INT32)u;
    }

    /* The codestream passed to the library is the whole input (anchor: the PoC
       bytes go through unchanged, as in the reference harness). */
    MemFile mf;
    mf.pabyData = data;
    mf.nCurPos  = 0;
    mf.nLength  = size;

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

    opj_stream_set_user_data(pStream, &mf, NULL);
    opj_stream_set_user_data_length(pStream, mf.nLength);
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

    /* Set a user-chosen decode area with the carved (possibly inverted/empty)
       bounds. This is the distinct route: we feed the tile decoder a window
       whose geometry is not derived from the full output image. The library
       may reject obviously bad values and return OPJ_FALSE; in that case we
       fall through to a whole-image decode so the DWT is still exercised. */
    opj_set_decode_area(pCodec, pImage, da_x0, da_y0, da_x1, da_y1);

    /* NEW ROUTE: the tile-wise decoder API (opj_read_tile_header +
       opj_decode_tile_data). This reaches opj_j2k_decode_tile with
       m_output_image == NULL so the bounds fall back to m_private_image (full
       tile dims) — a different bounds source than opj_decode uses — and still
       drives opj_tcd_decode_tile -> opj_tcd_dwt_decode with un-reconciled
       window geometry. None of the accepted harnesses call these functions. */
    OPJ_BYTE *l_data = NULL;
    OPJ_UINT32 l_data_size = 0;

    for (int iter = 0; iter < 4; ++iter) {
        OPJ_UINT32 l_tile_index = 0;
        OPJ_UINT32 l_req_size = 0;
        OPJ_INT32 l_x0 = 0, l_y0 = 0, l_x1 = 0, l_y1 = 0;
        OPJ_UINT32 l_nb_comps = 0;
        OPJ_BOOL l_go_on = OPJ_FALSE;

        if (!opj_read_tile_header(pCodec, pStream,
                                  &l_tile_index, &l_req_size,
                                  &l_x0, &l_y0, &l_x1, &l_y1,
                                  &l_nb_comps, &l_go_on)) {
            break;
        }
        if (!l_go_on) {
            break;
        }

        /* Grow the buffer to the size the library asked for. Guard against
           absurd requests so the harness itself stays fast and does not OOM
           on the fixed build. */
        if (l_req_size == 0 || l_req_size > (OPJ_UINT32)(256u * 1024u * 1024u)) {
            break;
        }
        if (l_req_size > l_data_size) {
            OPJ_BYTE *p = (OPJ_BYTE*)realloc(l_data, l_req_size);
            if (!p) {
                break;
            }
            l_data = p;
            l_data_size = l_req_size;
        }

        /* This call drives opj_j2k_decode_tile -> opj_tcd_decode_tile ->
           opj_tcd_dwt_decode -> the partial/full inverse DWT with the
           m_private_image bounds. */
        if (!opj_decode_tile_data(pCodec, l_tile_index,
                                  l_data, l_req_size, pStream)) {
            break;
        }
    }

    free(l_data);

    opj_end_decompress(pCodec, pStream);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(pImage);

    return 0;
}