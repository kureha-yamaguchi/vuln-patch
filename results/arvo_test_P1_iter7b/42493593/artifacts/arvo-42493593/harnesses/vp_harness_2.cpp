#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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

/*
 * H2: opj_dwt_decode_real  (9/7 irreversible partial-tile inverse DWT)
 *
 * Route: opj_decode -> opj_j2k_decode -> ... -> opj_tcd_dwt_decode, where the
 *   COD/COC transform field qmfbid == 0 selects the irreversible 9/7 branch
 *   (opj_dwt_decode_real / opj_dwt_decode_partial_tile_real), the 9/7 sibling of
 *   the faulting 5/3 opj_dwt_decode_partial_tile.
 *
 * We build a minimal J2K codestream skeleton in the harness: fixed SOC + the
 * marker framing, but we let the fuzzer own the SIZ geometry / subsampling /
 * offsets and the COD/quantization bytes.  Crucially we force the COD transform
 * field (qmfbid) to 0 so the library takes the 9/7 route, and we also issue a
 * fuzzer-controlled opj_set_decode_area so the user-chosen window bounds flow
 * into the partial-tile DWT (which is what selects the *partial* variant).
 *
 * We also keep the generic decode path on the raw bytes, so the recorded PoC
 * (and its mutations) continue to drive the API the same way the reference
 * harness does, anchoring the fuzzer in the right dialect.
 */

static void write_be16(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

static void write_be32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static uint32_t rd32(const uint8_t* d) {
    return ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) |
           ((uint32_t)d[2] << 8) | (uint32_t)d[3];
}

/* Build a J2K codestream forcing the 9/7 (qmfbid=0) branch, with
 * fuzzer-controlled geometry. Returns a heap buffer (caller frees) or NULL. */
static uint8_t* build_j2k_97(const uint8_t* data, size_t size, size_t* out_len)
{
    /* We need at least a chunk of control bytes. */
    if (size < 40) {
        return NULL;
    }

    /* Carve controlling geometry fields from the fuzz bytes. Give libFuzzer the
     * whole range on the fields the root cause depends on. */
    uint32_t Xsiz  = rd32(data + 0);
    uint32_t Ysiz  = rd32(data + 4);
    uint32_t XOsiz = rd32(data + 8);
    uint32_t YOsiz = rd32(data + 12);
    uint32_t XTsiz = rd32(data + 16);
    uint32_t YTsiz = rd32(data + 20);
    uint32_t XTOsiz = rd32(data + 24);
    uint32_t YTOsiz = rd32(data + 28);
    uint8_t  XRsiz = data[32] ? data[32] : 1;
    uint8_t  YRsiz = data[33] ? data[33] : 1;
    uint8_t  numres = (uint8_t)((data[34] % 10) + 1); /* 1..10 decomposition levels+1 */
    uint8_t  prec   = (uint8_t)((data[35] & 0x1F) | 0x07); /* component precision-1 bits */

    /* Payload bytes for the tile (packets). Keep it small. */
    const uint8_t* payload = data + 36;
    size_t payload_len = size - 36;
    if (payload_len > 512) payload_len = 512;

    /* Allocate a generous buffer. */
    size_t cap = 256 + payload_len;
    uint8_t* buf = (uint8_t*)malloc(cap);
    if (!buf) return NULL;
    size_t pos = 0;

    /* SOC */
    buf[pos++] = 0xFF; buf[pos++] = 0x4F;

    /* SIZ marker: 0xFF51 */
    buf[pos++] = 0xFF; buf[pos++] = 0x51;
    {
        const uint32_t Csiz = 1;             /* single component */
        uint32_t Lsiz = 38 + 3 * Csiz;       /* standard SIZ length */
        write_be16(buf + pos, Lsiz); pos += 2;
        write_be16(buf + pos, 0);    pos += 2; /* Rsiz / capabilities */
        write_be32(buf + pos, Xsiz);  pos += 4;
        write_be32(buf + pos, Ysiz);  pos += 4;
        write_be32(buf + pos, XOsiz); pos += 4;
        write_be32(buf + pos, YOsiz); pos += 4;
        write_be32(buf + pos, XTsiz); pos += 4;
        write_be32(buf + pos, YTsiz); pos += 4;
        write_be32(buf + pos, XTOsiz); pos += 4;
        write_be32(buf + pos, YTOsiz); pos += 4;
        write_be16(buf + pos, (uint32_t)Csiz); pos += 2;
        /* component: Ssiz, XRsiz, YRsiz */
        buf[pos++] = prec;      /* precision-1 and sign bit */
        buf[pos++] = XRsiz;
        buf[pos++] = YRsiz;
    }

    /* COD marker: 0xFF52, force qmfbid=0 (9/7 irreversible) */
    buf[pos++] = 0xFF; buf[pos++] = 0x52;
    {
        uint32_t Lcod = 12;
        write_be16(buf + pos, Lcod); pos += 2;
        buf[pos++] = 0x00;                 /* Scod: no precinct partition */
        /* SGcod: progression(1) + nlayers(2) + MCT(1) */
        buf[pos++] = 0x00;                 /* progression order LRCP */
        write_be16(buf + pos, 1); pos += 2; /* num layers */
        buf[pos++] = 0x00;                 /* MCT off */
        /* SPcod: decomp levels, cbw, cbh, cbstyle, transform */
        buf[pos++] = (uint8_t)(numres - 1); /* number of decomposition levels */
        buf[pos++] = 0x04;                 /* code-block width exp - 2 (=> 64) */
        buf[pos++] = 0x04;                 /* code-block height exp - 2 */
        buf[pos++] = 0x00;                 /* code-block style */
        buf[pos++] = 0x00;                 /* transform: 0 = 9/7 irreversible */
    }

    /* QCD marker: 0xFF5C -- irreversible needs scalar expounded quant.
     * Provide enough entries for the declared resolutions. 3*numres - 2 subbands. */
    buf[pos++] = 0xFF; buf[pos++] = 0x5C;
    {
        uint32_t nbands = 3u * numres - 2u;
        if (nbands > 97) nbands = 97; /* keep sane */
        uint32_t Lqcd = 1 + 2 * nbands; /* Sqcd + 2 bytes per band (scalar expounded) */
        write_be16(buf + pos, Lqcd); pos += 2;
        buf[pos++] = 0x40; /* Sqcd: scalar expounded (0x2), guard bits 2 (<<5)=0x40 approx */
        for (uint32_t i = 0; i < nbands; i++) {
            /* exponent (5 bits) and mantissa (11 bits) */
            write_be16(buf + pos, 0x0800);
            pos += 2;
        }
    }

    /* SOT marker: 0xFF90 */
    buf[pos++] = 0xFF; buf[pos++] = 0x90;
    size_t sot_len_pos;
    {
        uint32_t Lsot = 10;
        write_be16(buf + pos, Lsot); pos += 2;
        write_be16(buf + pos, 0);    pos += 2; /* Isot: tile index 0 */
        sot_len_pos = pos;
        write_be32(buf + pos, 0);    pos += 4; /* Psot: filled below */
        buf[pos++] = 0x00;                     /* TPsot */
        buf[pos++] = 0x01;                     /* TNsot */
    }
    size_t tile_part_start = pos - 12; /* start of SOT marker */

    /* SOD marker: 0xFF93 */
    buf[pos++] = 0xFF; buf[pos++] = 0x93;

    /* tile payload */
    if (payload_len) {
        memcpy(buf + pos, payload, payload_len);
        pos += payload_len;
    }

    /* Fill Psot: length of tile-part from SOT marker to end of tile data */
    {
        uint32_t psot = (uint32_t)(pos - tile_part_start);
        write_be32(buf + sot_len_pos, psot);
    }

    /* EOC marker: 0xFFD9 */
    buf[pos++] = 0xFF; buf[pos++] = 0xD9;

    *out_len = pos;
    return buf;
}

static void run_decode(const uint8_t* bytes, size_t len, int use_decode_area,
                       uint32_t ax0, uint32_t ay0, uint32_t ax1, uint32_t ay1)
{
    OPJ_CODEC_FORMAT eCodecFormat = OPJ_CODEC_J2K;

    /* must start with J2K magic */
    if (len < 2 || bytes[0] != 0xFF || bytes[1] != 0x4F) {
        return;
    }

    opj_codec_t* pCodec = opj_create_decompress(eCodecFormat);
    if (!pCodec) {
        return;
    }

    opj_set_info_handler(pCodec, InfoCallback, NULL);
    opj_set_warning_handler(pCodec, WarningCallback, NULL);
    opj_set_error_handler(pCodec, ErrorCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(pCodec, &parameters)) {
        opj_destroy_codec(pCodec);
        return;
    }

    MemFile memFile;
    memFile.pabyData = bytes;
    memFile.nCurPos = 0;
    memFile.nLength = len;

    opj_stream_t* pStream = opj_stream_create(1024, OPJ_TRUE);
    if (!pStream) {
        opj_destroy_codec(pCodec);
        return;
    }
    opj_stream_set_user_data(pStream, &memFile, NULL);
    opj_stream_set_user_data_length(pStream, len);
    opj_stream_set_read_function(pStream, ReadCallback);
    opj_stream_set_seek_function(pStream, SeekCallback);
    opj_stream_set_skip_function(pStream, SkipCallback);

    opj_image_t* pImage = NULL;
    if (!opj_read_header(pStream, pCodec, &pImage)) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        if (pImage) opj_image_destroy(pImage);
        return;
    }

    if (!pImage) {
        opj_stream_destroy(pStream);
        opj_destroy_codec(pCodec);
        return;
    }

    if (use_decode_area) {
        /* Fuzzer-chosen (possibly inverted / empty) decode window; do not clamp. */
        opj_set_decode_area(pCodec, pImage,
                            (OPJ_INT32)ax0, (OPJ_INT32)ay0,
                            (OPJ_INT32)ax1, (OPJ_INT32)ay1);
    }

    if (opj_decode(pCodec, pStream, pImage)) {
        opj_end_decompress(pCodec, pStream);
    }

    opj_destroy_codec(pCodec);
    opj_stream_destroy(pStream);
    opj_image_destroy(pImage);
}

static const unsigned char jpc_header[] = {0xff, 0x4f};
static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    /* 1) Anchor: drive the raw fuzz bytes through the generic decode path the
     *    same way the reference harness does (so the recorded PoC remains a
     *    valid seed and its mutations keep exercising the 5/3 and JP2 paths). */
    if (size >= sizeof(jpc_header) &&
            memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        run_decode(data, size, 0, 0, 0, 0, 0);
    }

    /* 2) Explore H2: synthesize a 9/7 (qmfbid=0) codestream with
     *    fuzzer-controlled geometry, and drive a fuzzer-controlled decode
     *    window into the *partial* irreversible DWT (opj_dwt_decode_real /
     *    opj_dwt_decode_partial_tile_real). */
    if (size >= 56) {
        size_t built_len = 0;
        uint8_t* built = build_j2k_97(data, size, &built_len);
        if (built) {
            /* Derive a decode window from trailing fuzz bytes (full range). */
            uint32_t ax0 = rd32(data + 36);
            uint32_t ay0 = rd32(data + 40);
            uint32_t ax1 = rd32(data + 44);
            uint32_t ay1 = rd32(data + 48);
            run_decode(built, built_len, 1, ax0, ay0, ax1, ay1);
            free(built);
        }
    }

    return 0;
}