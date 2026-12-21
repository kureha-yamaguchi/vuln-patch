#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + bytes >= file->nLength) {
        size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (bytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* user) {
    static_cast<MemFile*>(user)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user) {
    static_cast<MemFile*>(user)->nCurPos += bytes;
    return bytes;
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    return 0;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format,
                   bool randomTile) {
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;
    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }
    opj_stream_set_user_data(stream, &file, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = NULL;
    if (opj_read_header(stream, codec, &image)) {
        if (randomTile) {
            // A separate decoder instance exercises random tile access on
            // the same constructed, single-tile codestream.
            if (opj_get_decoded_tile(codec, stream, image, 0))
                opj_end_decompress(codec, stream);
        } else {
            if (opj_decode(codec, stream, image))
                opj_end_decompress(codec, stream);
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t Read32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put32(std::vector<uint8_t>& out, const uint8_t* p) {
    out.insert(out.end(), p, p + 4);
}

static void PutMarker(std::vector<uint8_t>& out, uint8_t marker) {
    out.push_back(0xff);
    out.push_back(marker);
}

// Keep the seed's COD, QCD and compressed tile bytes, but give them an
// independently assembled SIZ grid with exactly one tile.
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out) {
    if (size < 51 || size > 65536)
        return false;

    uint32_t width = Read32(data + 8);
    uint32_t height = Read32(data + 12);
    if (!width || !height || uint64_t(width) * height > 1048576)
        return false;

    PutMarker(out, 0x4f);             // SOC
    PutMarker(out, 0x51);             // SIZ
    out.push_back(0x00);
    out.push_back(0x2f);             // Three components
    out.push_back(data[6]);           // Rsiz
    out.push_back(data[7]);
    Put32(out, data + 8);             // Xsiz
    Put32(out, data + 12);            // Ysiz
    for (int i = 0; i < 8; ++i)
        out.push_back(0);             // XOsiz, YOsiz
    Put32(out, data + 8);             // XTsiz = Xsiz
    Put32(out, data + 12);            // YTsiz = Ysiz
    for (int i = 0; i < 8; ++i)
        out.push_back(0);             // XTOsiz, YTOsiz
    out.push_back(0);
    out.push_back(3);                 // Csiz
    out.insert(out.end(), data + 42, data + 51); // Component sampling

    // SIZ occupied bytes 0..50 in the seed. Preserve complete COD/QCD
    // marker segments, including fuzzed resolution and transform settings.
    size_t pos = 51;
    bool cod = false, qcd = false;
    while (pos + 4 <= size && data[pos] == 0xff &&
           data[pos + 1] != 0x90) {
        size_t segment = (size_t(data[pos + 2]) << 8) | data[pos + 3];
        if (segment < 2 || segment > size - pos - 2)
            break;
        if (data[pos + 1] == 0x52)
            cod = true;
        if (data[pos + 1] == 0x5c)
            qcd = true;
        out.insert(out.end(), data + pos, data + pos + 2 + segment);
        pos += 2 + segment;
    }
    if (!cod || !qcd || pos + 12 > size ||
        data[pos] != 0xff || data[pos + 1] != 0x90)
        return false;

    size_t sotLength = (size_t(data[pos + 2]) << 8) | data[pos + 3];
    if (sotLength < 10 || sotLength > size - pos - 2)
        return false;
    size_t sod = pos + 2 + sotLength;
    if (sod + 2 > size || data[sod] != 0xff || data[sod + 1] != 0x93)
        return false;

    PutMarker(out, 0x90);             // One SOT
    out.push_back(0);
    out.push_back(10);                // Lsot
    out.push_back(0);
    out.push_back(0);                 // Isot
    for (int i = 0; i < 4; ++i)
        out.push_back(0);             // Psot: extends to EOC
    out.push_back(0);                 // TPsot
    out.push_back(1);                 // TNsot
    PutMarker(out, 0x93);             // SOD

    size_t payloadEnd = size;
    if (payloadEnd >= sod + 4 &&
        data[payloadEnd - 2] == 0xff && data[payloadEnd - 1] == 0xd9)
        payloadEnd -= 2;
    out.insert(out.end(), data + sod + 2, data + payloadEnd);
    PutMarker(out, 0xd9);             // EOC
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    OPJ_CODEC_FORMAT format;
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 8 &&
               memcmp(data + 4, "\x6a\x50\x20\x20", 4) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> singleTile;
        if (MakeSingleTile(data, size, singleTile)) {
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, false);
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
        }
    }

    // Anchor: the original, unsplit input is passed to the same in-memory
    // decoder path with default parameters.
    Decode(data, size, format, false);
    return 0;
}