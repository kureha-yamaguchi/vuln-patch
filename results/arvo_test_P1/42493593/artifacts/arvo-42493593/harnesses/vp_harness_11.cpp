#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdio.h>
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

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

    /* New route: multithreaded tier-1 decoding path. */
    if (opj_has_thread_support()) {
        int nthreads = opj_get_num_cpus();
        if (nthreads < 2) nthreads = 2;
        if (nthreads > 4) nthreads = 4;
        opj_codec_set_threads(pCodec, nthreads);
    }

    /* Different stream construction route with a small internal buffer. */
    opj_stream_t *pStream = opj_stream_create(256, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return 0;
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

    opj_image_t *psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        return 0;
    }

    OPJ_UINT32 width = psImage->x1 - psImage->x0;
    OPJ_UINT32 height = psImage->y1 - psImage->y0;
    if (width == 0 || height == 0 || psImage->numcomps == 0 ||
            (OPJ_UINT64)width * height * psImage->numcomps > 64U * 1024U * 1024U) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        return 0;
    }

    /* New route: inspect codestream info/index to pick a window that
       straddles the first tile, forcing partial-tile DWT decoding. */
    OPJ_INT32 wx0 = (OPJ_INT32)psImage->x0;
    OPJ_INT32 wy0 = (OPJ_INT32)psImage->y0;
    OPJ_INT32 wx1 = (OPJ_INT32)psImage->x1;
    OPJ_INT32 wy1 = (OPJ_INT32)psImage->y1;

    opj_codestream_info_v2_t* pInfo = opj_get_cstr_info(pCodec);
    if (pInfo) {
        OPJ_UINT32 tdx = pInfo->tdx ? pInfo->tdx : width;
        OPJ_UINT32 tdy = pInfo->tdy ? pInfo->tdy : height;
        /* Window: odd-offset start inside first tile, ending mid-way through
           (or past) the first tile boundary. */
        OPJ_UINT64 sx = (OPJ_UINT64)psImage->x0 + (width > 2 ? 1 : 0);
        OPJ_UINT64 sy = (OPJ_UINT64)psImage->y0 + (height > 2 ? 1 : 0);
        OPJ_UINT64 ex = (OPJ_UINT64)pInfo->tx0 + tdx + tdx / 2;
        OPJ_UINT64 ey = (OPJ_UINT64)pInfo->ty0 + tdy + tdy / 2;
        if (ex > psImage->x1) ex = psImage->x1;
        if (ey > psImage->y1) ey = psImage->y1;
        if (ex > sx + 1 && ey > sy + 1 && ex <= INT_MAX && ey <= INT_MAX) {
            wx0 = (OPJ_INT32)sx;
            wy0 = (OPJ_INT32)sy;
            wx1 = (OPJ_INT32)ex;
            wy1 = (OPJ_INT32)ey;
        }
        opj_destroy_cstr_info(&pInfo);
    }

    opj_codestream_index_t* pIndex = opj_get_cstr_index(pCodec);
    if (pIndex) {
        opj_destroy_cstr_index(&pIndex);
    }

    if (!opj_set_decode_area(pCodec, psImage, wx0, wy0, wx1, wy1)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        return 0;
    }

    if (opj_decode(pCodec, pStream, psImage)) {
        /* Oracle: decoded component sizes must fit within the requested window. */
        for (OPJ_UINT32 c = 0; c < psImage->numcomps; c++) {
            opj_image_comp_t* comp = &psImage->comps[c];
            if (comp->data && comp->dx && comp->dy) {
                OPJ_UINT32 maxw = (OPJ_UINT32)(((OPJ_UINT64)(wx1 - wx0) + comp->dx) / comp->dx) + 1;
                OPJ_UINT32 maxh = (OPJ_UINT32)(((OPJ_UINT64)(wy1 - wy0) + comp->dy) / comp->dy) + 1;
                if (comp->factor == 0 && (comp->w > maxw || comp->h > maxh)) {
                    fprintf(stderr, "[oracle:window-size] comp %u w=%u h=%u exceeds window %ux%u\n",
                            c, comp->w, comp->h, maxw, maxh);
                    abort();
                }
            }
        }
        opj_end_decompress(pCodec, pStream);
    }

    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);
    return 0;
}