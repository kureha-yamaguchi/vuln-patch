#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <cstdio>
#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void QuietCallback(const char *, void *) {}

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

    /* Control bits derived from the tail, but the whole buffer stays the file */
    uint32_t ctrl = 0x9e3779b9u;
    {
        size_t n = len < 8 ? len : 8;
        for (size_t i = 0; i < n; i++) {
            ctrl = ctrl * 31u + buf[len - 1 - i];
        }
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) return 0;
    opj_set_info_handler(pCodec, QuietCallback, NULL);
    opj_set_warning_handler(pCodec, QuietCallback, NULL);
    opj_set_error_handler(pCodec, QuietCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    /* Reduce through the decoder parameters option path */
    static const unsigned reduces[4] = {0, 0, 1, 2};
    parameters.cp_reduce = reduces[ctrl & 3];
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return 0;
    }

    opj_stream_t *pStream = opj_stream_create(1024, OPJ_TRUE);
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

    opj_image_t * psImage = NULL;
    if (!opj_read_header(pStream, pCodec, &psImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        opj_image_destroy(psImage);
        return 0;
    }

    /* New route: query the codestream tile grid and index */
    opj_codestream_info_v2_t* pInfo = opj_get_cstr_info(pCodec);
    opj_codestream_index_t* pIndex = opj_get_cstr_index(pCodec);

    OPJ_INT32 ix0 = (OPJ_INT32)psImage->x0;
    OPJ_INT32 iy0 = (OPJ_INT32)psImage->y0;
    OPJ_INT32 ix1 = (OPJ_INT32)psImage->x1;
    OPJ_INT32 iy1 = (OPJ_INT32)psImage->y1;

    OPJ_INT32 ax0 = ix0, ay0 = iy0, ax1 = ix1, ay1 = iy1;
    if (pInfo && pInfo->tw > 0 && pInfo->th > 0 && pInfo->tdx > 0 && pInfo->tdy > 0) {
        uint64_t ntiles = (uint64_t)pInfo->tw * pInfo->th;
        uint32_t t = (uint32_t)((ctrl >> 2) % ntiles);
        uint64_t tx = (uint64_t)pInfo->tx0 + (uint64_t)(t % pInfo->tw) * pInfo->tdx;
        uint64_t ty = (uint64_t)pInfo->ty0 + (uint64_t)(t / pInfo->tw) * pInfo->tdy;
        uint64_t tx1 = tx + pInfo->tdx;
        uint64_t ty1 = ty + pInfo->tdy;
        if (tx < (uint64_t)ix0) tx = (uint64_t)ix0;
        if (ty < (uint64_t)iy0) ty = (uint64_t)iy0;
        if (tx1 > (uint64_t)ix1) tx1 = (uint64_t)ix1;
        if (ty1 > (uint64_t)iy1) ty1 = (uint64_t)iy1;
        if (tx < tx1 && ty < ty1) {
            uint64_t w = tx1 - tx, h = ty1 - ty;
            /* partial window within the tile, odd offsets to stress partial DWT */
            uint64_t ox = w > 1 ? ((ctrl >> 8) % w) : 0;
            uint64_t oy = h > 1 ? ((ctrl >> 16) % h) : 0;
            uint64_t ww = w - ox;
            uint64_t hh = h - oy;
            if (ww > 1) ww = 1 + ((ctrl >> 4) % ww);
            if (hh > 1) hh = 1 + ((ctrl >> 12) % hh);
            ax0 = (OPJ_INT32)(tx + ox);
            ay0 = (OPJ_INT32)(ty + oy);
            ax1 = (OPJ_INT32)(tx + ox + ww);
            ay1 = (OPJ_INT32)(ty + oy + hh);
        }
    }
    /* Cap area to avoid OOM */
    if ((int64_t)ax1 - ax0 > 1024) ax1 = ax0 + 1024;
    if ((int64_t)ay1 - ay0 > 1024) ay1 = ay0 + 1024;

    OPJ_BOOL ok = opj_set_decode_area(pCodec, psImage, ax0, ay0, ax1, ay1);
    if (ok) {
        ok = opj_decode(pCodec, pStream, psImage);
        if (ok) {
            /* Oracle: a successful decode must supply data for every non-empty comp */
            for (OPJ_UINT32 c = 0; c < psImage->numcomps; c++) {
                opj_image_comp_t* comp = &psImage->comps[c];
                if (comp->w > 0 && comp->h > 0 && comp->data == NULL) {
                    fprintf(stderr, "[oracle:null-comp-data] comp %u %ux%u decoded OK but data NULL\n",
                            c, comp->w, comp->h);
                    std::abort();
                }
            }
            opj_end_decompress(pCodec, pStream);
        }
    }

    if (pInfo) opj_destroy_cstr_info(&pInfo);
    if (pIndex) opj_destroy_cstr_index(&pIndex);
    opj_stream_destroy(pStream);
    opj_destroy_codec(pCodec);
    opj_image_destroy(psImage);
    return 0;
}