#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "openjpeg.h"

/*
 * H2 harness: opj_dwt_decode_real (9/7 irreversible partial-tile DWT).
 *
 * Route: opj_decode -> opj_j2k_decode -> opj_j2k_decode_tiles ->
 *        opj_j2k_decode_tile -> opj_tcd_decode_tile -> opj_tcd_dwt_decode
 *        -> (qmfbid != 1) opj_dwt_decode_real.
 *
 * Same memory-stream decode path as the PoC reference harness, but this
 * harness synthesises a J2K codestream whose COD transform field selects
 * the 9/7 irreversible branch (SPcod transformation / qmfbid = 0), so that
 * opj_tcd_dwt_decode takes the else branch into opj_dwt_decode_real, the
 * 9/7 sibling of the faulting opj_dwt_decode_partial_tile.
 *
 * The fuzzer owns the SIZ geometry (Xsiz/Ysiz/XOsiz/YOsiz, tile grid,
 * per-component subsampling) and quantization fields, which are the
 * controlling knobs for the unsigned window-difference wrap described in
 * the root-cause statement. We give libFuzzer the whole range on those
 * fields and do not clamp them to "safe" values.
 */

typedef struct {
    const uint8_t* pabyData;
    size_t         nCurPos;
    size_t         nLength;
} MemFile;

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes, void* pUserData)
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

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = (size_t)nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += (size_t)nBytes;
    return nBytes;
}

/* big-endian helpers for codestream construction */
static void put16(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}
static void put32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/*
 * Build a minimal single-component J2K codestream selecting the 9/7
 * irreversible transform. Geometry fields are carved from the fuzz input.
 * Returns number of bytes written into out (caller-provided, large enough),
 * or 0 on failure.
 */
static size_t BuildJ2K(const uint8_t* data, size_t size,
                       uint8_t* out, size_t outcap)
{
    /* We need a handful of geometry bytes from the fuzzer. */
    if (size < 32) {
        return 0;
    }

    /* Carve the controlling SIZ fields straight from fuzz bytes. */
    uint32_t Xsiz  = (uint32_t)((data[0] << 8) | data[1]);
    uint32_t Ysiz  = (uint32_t)((data[2] << 8) | data[3]);
    uint32_t XOsiz = (uint32_t)(data[4]);
    uint32_t YOsiz = (uint32_t)(data[5]);
    uint32_t XTsiz = (uint32_t)((data[6] << 8) | data[7]);
    uint32_t YTsiz = (uint32_t)((data[8] << 8) | data[9]);
    uint32_t XTOsiz = (uint32_t)(data[10]);
    uint32_t YTOsiz = (uint32_t)(data[11]);
    uint8_t  XRsiz = data[12];
    uint8_t  YRsiz = data[13];
    uint8_t  numresm1 = data[14];       /* decomposition levels knob */
    uint8_t  prec = data[15];

    /* Sanitise only the strictly-must-be-nonzero divisors that would make
     * the library reject the stream before reaching the DWT. We keep the
     * rest wide open so the window-difference wrap can be reached. */
    if (XRsiz == 0) XRsiz = 1;
    if (YRsiz == 0) YRsiz = 1;
    if (XTsiz == 0) XTsiz = 1;
    if (YTsiz == 0) YTsiz = 1;
    if (Xsiz == 0) Xsiz = 1;
    if (Ysiz == 0) Ysiz = 1;
    /* tile offset must be <= image offset and < tile-width constraints;
     * library validates these, keep modest to pass SIZ sanity. */
    if (XTOsiz > XOsiz) XTOsiz = XOsiz;
    if (YTOsiz > YOsiz) YTOsiz = YOsiz;

    uint32_t numres = (numresm1 % 10) + 1; /* 1..10 */

    size_t pos = 0;

    /* SOC */
    if (pos + 2 > outcap) return 0;
    out[pos++] = 0xff; out[pos++] = 0x4f;

    /* SIZ marker: 0xff 0x51, Lsiz, Rsiz, Xsiz, Ysiz, XOsiz, YOsiz,
       XTsiz, YTsiz, XTOsiz, YTOsiz, Csiz, then per-component 3 bytes */
    {
        uint32_t Csiz = 1;
        uint32_t Lsiz = 38 + 3 * Csiz;
        if (pos + 2 + Lsiz > outcap) return 0;
        out[pos++] = 0xff; out[pos++] = 0x51;
        put16(out + pos, Lsiz); pos += 2;
        put16(out + pos, 0);     pos += 2;      /* Rsiz */
        put32(out + pos, Xsiz);  pos += 4;
        put32(out + pos, Ysiz);  pos += 4;
        put32(out + pos, XOsiz); pos += 4;
        put32(out + pos, YOsiz); pos += 4;
        put32(out + pos, XTsiz); pos += 4;
        put32(out + pos, YTsiz); pos += 4;
        put32(out + pos, XTOsiz); pos += 4;
        put32(out + pos, YTOsiz); pos += 4;
        put16(out + pos, Csiz);  pos += 2;
        /* component 0: Ssiz (precision-1, unsigned), XRsiz, YRsiz */
        out[pos++] = (uint8_t)((prec % 38));    /* bit depth - 1 */
        out[pos++] = XRsiz;
        out[pos++] = YRsiz;
    }

    /* COD marker: 0xff 0x52
       Lcod, Scod, SGcod(3: progression,#layers(2),mct),
       SPcod: numdecomp, cbw-2, cbh-2, cbstyle, transformation(0=9/7 irrev) */
    {
        uint32_t Lcod = 12;
        if (pos + 2 + Lcod > outcap) return 0;
        out[pos++] = 0xff; out[pos++] = 0x52;
        put16(out + pos, Lcod); pos += 2;
        out[pos++] = 0x00;                 /* Scod: no precinct partition */
        /* SGcod */
        out[pos++] = 0x00;                 /* progression order LRCP */
        put16(out + pos, 1); pos += 2;     /* number of layers */
        out[pos++] = 0x00;                 /* MCT: none (single comp) */
        /* SPcod */
        out[pos++] = (uint8_t)(numres - 1); /* number of decomposition levels */
        out[pos++] = 0x04;                 /* code-block width exp - 2 */
        out[pos++] = 0x04;                 /* code-block height exp - 2 */
        out[pos++] = 0x00;                 /* code-block style */
        out[pos++] = 0x00;                 /* TRANSFORMATION: 0 => 9/7 irrev */
    }

    /* QCD marker: 0xff 0x5c. For 9/7 (irreversible) use expounded/derived
       quantization. Use Sqcd = scalar derived (0x20) with one guard-bit set,
       followed by the step size words. For derived (0x1) we supply a single
       SPqcd 16-bit value. */
    {
        /* scalar derived quantization: Sqcd = 1 | (guardbits<<5) */
        uint32_t Lqcd = 3 + 2; /* Lqcd + Sqcd(1) + one 16-bit SPqcd */
        if (pos + 2 + Lqcd > outcap) return 0;
        out[pos++] = 0xff; out[pos++] = 0x5c;
        put16(out + pos, Lqcd); pos += 2;
        out[pos++] = (uint8_t)((2 << 5) | 0x1); /* 2 guard bits, derived */
        put16(out + pos, 0x0800); pos += 2;     /* one step-size word */
    }

    /* SOT marker: 0xff 0x90, Lsot(10), Isot(2), Psot(4), TPsot(1), TNsot(1) */
    size_t sot_psot_pos = 0;
    {
        if (pos + 2 + 10 > outcap) return 0;
        out[pos++] = 0xff; out[pos++] = 0x90;
        put16(out + pos, 10); pos += 2;    /* Lsot */
        put16(out + pos, 0);  pos += 2;    /* Isot: tile 0 */
        sot_psot_pos = pos;                /* fill Psot later */
        put32(out + pos, 0);  pos += 4;    /* Psot placeholder */
        out[pos++] = 0x00;                 /* TPsot */
        out[pos++] = 0x01;                 /* TNsot */
    }

    /* SOD marker: 0xff 0x93 then tile-part data (fuzz payload) */
    {
        if (pos + 2 > outcap) return 0;
        out[pos++] = 0xff; out[pos++] = 0x93;
    }

    /* Append remaining fuzz bytes as the packet/tile data body. */
    {
        size_t avail = size - 16;
        const uint8_t* body = data + 16;
        if (avail > outcap - pos - 2) {
            avail = outcap - pos - 2;
        }
        memcpy(out + pos, body, avail);
        pos += avail;
    }

    /* Psot = bytes from start of SOT marker to end of tile-part.
       SOT marker started at (sot_psot_pos - 4) relative; compute full
       tile-part length as (pos - (sot_marker_start)). The SOT marker start
       is sot_psot_pos - 4 (Isot) - 2 (Lsot) - 2 (marker) = sot_psot_pos - 8. */
    {
        size_t sot_start = sot_psot_pos - 4 /*Isot*/ - 2 /*Lsot*/ - 2 /*marker*/;
        uint32_t psot = (uint32_t)(pos - sot_start);
        /* Account for EOC appended below being outside the tile-part. */
        put32(out + sot_psot_pos, psot);
    }

    /* EOC marker */
    if (pos + 2 > outcap) return 0;
    out[pos++] = 0xff; out[pos++] = 0xd9;

    return pos;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 32) {
        return 0;
    }

    /* Build the 9/7 J2K codestream in-memory. */
    static const size_t kOutCap = 1 << 16;
    uint8_t* out = (uint8_t*)malloc(kOutCap);
    if (!out) {
        return 0;
    }
    size_t outlen = BuildJ2K(data, size, out, kOutCap);
    if (outlen == 0) {
        free(out);
        return 0;
    }

    /* Set up memory stream over the synthesised codestream. */
    MemFile mf;
    mf.pabyData = out;
    mf.nCurPos = 0;
    mf.nLength = outlen;

    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE /*read*/);
    if (!stream) {
        free(out);
        return 0;
    }
    opj_stream_set_user_data(stream, &mf, NULL);
    opj_stream_set_user_data_length(stream, (OPJ_UINT64)outlen);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t* codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec) {
        opj_stream_destroy(stream);
        free(out);
        return 0;
    }

    opj_set_info_handler(codec, InfoCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_error_handler(codec, ErrorCallback, NULL);

    opj_dparameters_t params;
    opj_set_default_decoder_parameters(&params);
    opj_setup_decoder(codec, &params);

    opj_image_t* image = NULL;
    if (opj_read_header(stream, codec, &image) && image) {
        /* Use the full image area as the decode region: this is the
         * same bounds source as the PoC path (m_output_image), but with
         * the 9/7 transform selected the DWT dispatch lands in
         * opj_dwt_decode_real -> opj_dwt_decode_partial_tile_real. */
        if (opj_set_decode_area(codec, image,
                                image->x0, image->y0,
                                image->x1, image->y1)) {
            if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
    free(out);
    return 0;
}