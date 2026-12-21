#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

typedef struct {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
} MemFile;

static void ErrorCallback(const char* msg, void*) { (void)msg; }
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void* pUserData)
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
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += nBytes;
    return nBytes;
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        return;
    }
    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile memFile = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }
    opj_stream_set_user_data(stream, &memFile, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = NULL;
    if (opj_read_header(stream, codec, &image)) {
        if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint16_t Read16(const uint8_t* p)
{
    return (uint16_t)((uint16_t(p[0]) << 8) | p[1]);
}

static uint32_t Read32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | p[3];
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(uint8_t(value >> 8));
    out.push_back(uint8_t(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(uint8_t(value >> 24));
    out.push_back(uint8_t(value >> 16));
    out.push_back(uint8_t(value >> 8));
    out.push_back(uint8_t(value));
}

/* Preserve the fuzzed coding markers and tile bytes, but put them in a
   one-tile image whose origin and tile origin are both zero. */
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 42 || size > 65536 ||
        data[0] != 0xff || data[1] != 0x4f ||
        data[2] != 0xff || data[3] != 0x51) {
        return false;
    }

    const uint32_t width = Read32(data + 8);
    const uint32_t height = Read32(data + 12);
    const uint16_t components = Read16(data + 40);
    if (!width || !height || !components || components > 4 ||
        width > 131072 || height > 131072 ||
        uint64_t(width) * height > 131072 ||
        size < size_t(42) + 3 * components) {
        return false;
    }

    const uint16_t originalSizLength = Read16(data + 4);
    size_t pos = size_t(4) + originalSizLength;
    if (originalSizLength < 38 || pos > size) {
        return false;
    }

    std::vector<uint8_t> cod, qcd;
    size_t sot = size;
    while (pos + 4 <= size && data[pos] == 0xff) {
        const uint16_t marker = Read16(data + pos);
        if (marker == 0xff90) {
            sot = pos;
            break;
        }
        const uint16_t markerLength = Read16(data + pos + 2);
        if (markerLength < 2 || size_t(markerLength) > size - pos - 2) {
            return false;
        }
        const size_t end = pos + 2 + markerLength;
        if (marker == 0xff52) {
            cod.assign(data + pos, data + end);
        } else if (marker == 0xff5c) {
            qcd.assign(data + pos, data + end);
        }
        pos = end;
    }
    if (cod.empty() || qcd.empty() || sot + 14 > size ||
        Read16(data + sot + 2) != 10 ||
        data[sot + 12] != 0xff || data[sot + 13] != 0x93) {
        return false;
    }

    const size_t payloadStart = sot + 14;
    size_t payloadEnd = size;
    const uint32_t originalTilePartLength = Read32(data + sot + 6);
    if (originalTilePartLength >= 14 &&
        originalTilePartLength <= size - sot) {
        payloadEnd = sot + originalTilePartLength;
    } else if (size >= payloadStart + 2 &&
               data[size - 2] == 0xff && data[size - 1] == 0xd9) {
        payloadEnd = size - 2;
    }
    if (payloadEnd < payloadStart) {
        return false;
    }

    out.reserve(64 + 3 * components + cod.size() + qcd.size() +
                payloadEnd - payloadStart);
    Put16(out, 0xff4f);                         // SOC
    Put16(out, 0xff51);                         // SIZ
    Put16(out, 38 + 3 * components);
    Put16(out, Read16(data + 6));               // Fuzzed capabilities
    Put32(out, width);                          // Fuzzed image geometry
    Put32(out, height);
    Put32(out, 0);                              // Image origin
    Put32(out, 0);
    Put32(out, width);                          // Exactly one tile
    Put32(out, height);
    Put32(out, 0);                              // Tile origin
    Put32(out, 0);
    Put16(out, components);
    out.insert(out.end(), data + 42, data + 42 + 3 * components);
    out.insert(out.end(), cod.begin(), cod.end());
    out.insert(out.end(), qcd.begin(), qcd.end());

    Put16(out, 0xff90);                         // SOT
    Put16(out, 10);
    Put16(out, 0);                              // The sole tile
    Put32(out, uint32_t(14 + payloadEnd - payloadStart));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);                         // SOD
    out.insert(out.end(), data + payloadStart, data + payloadEnd);
    Put16(out, 0xffd9);                         // EOC
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJp[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
        memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2BoxJp) &&
               memcmp(data + 4, jp2BoxJp, sizeof(jp2BoxJp)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> singleTile;
        if (MakeSingleTile(data, size, singleTile)) {
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K);
        }
    }

    /* The anchor always receives the complete, unmodified input through
       the reference harness's memory-stream callbacks and decode calls. */
    Decode(data, size, format);
    return 0;
}