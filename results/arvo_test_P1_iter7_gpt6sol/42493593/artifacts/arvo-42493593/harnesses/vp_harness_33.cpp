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

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    if (file->nCurPos >= file->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (file->nCurPos + bytes >= file->nLength) {
        size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos += bytes;
    return bytes;
}

static void DecodeBytes(const uint8_t* data, size_t size,
                        OPJ_CODEC_FORMAT format, bool getTile)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        return;
    }
    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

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
    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image)) {
        // The ordinary decode of the constructed codestream selects the
        // whole-single-tile path. A separate decoder exercises tile access.
        OPJ_BOOL decoded = getTile
            ? opj_get_decoded_tile(codec, stream, image, 0)
            : opj_decode(codec, stream, image);
        if (decoded) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static uint32_t Get32(const uint8_t* data)
{
    return (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
           (uint32_t(data[2]) << 8) | uint32_t(data[3]);
}

static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 65) {
        return out;
    }

    // These are the SIZ image dimensions in the raw J2K seed. Keep the
    // sampling triples and a COD resolution byte under fuzz-input control.
    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const uint8_t decompositions = data[61];
    if (width == 0 || height == 0 || width > 131072 ||
        height > 4096 || uint64_t(width) * height > 2000000 ||
        decompositions > 32 || size > 65536) {
        return out;
    }

    const bool irreversible = (data[64] & 1) == 0;
    const uint32_t bands = 1 + 3 * uint32_t(decompositions);

    Put16(out, 0xff4f);            // SOC
    Put16(out, 0xff51);            // SIZ
    Put16(out, 47);                // Three component sampling triples
    Put16(out, 0);                 // Rsiz
    Put32(out, width);             // Xsiz
    Put32(out, height);            // Ysiz
    Put32(out, 0);                 // XOsiz
    Put32(out, 0);                 // YOsiz
    Put32(out, width);             // One tile across
    Put32(out, height);            // One tile down
    Put32(out, 0);                 // XTOsiz
    Put32(out, 0);                 // YTOsiz
    Put16(out, 3);                 // Csiz
    out.insert(out.end(), data + 42, data + 51);

    Put16(out, 0xff52);            // COD
    Put16(out, 12);
    out.push_back(0);              // Scod
    out.push_back(0);              // LRCP
    Put16(out, 1);                 // One quality layer
    out.push_back(0);              // No MCT
    out.push_back(decompositions);
    out.push_back(4);              // Code-block width exponent
    out.push_back(4);              // Code-block height exponent
    out.push_back(0);              // Code-block style
    out.push_back(irreversible ? 0 : 1);

    Put16(out, 0xff5c);            // QCD
    Put16(out, 3 + bands * (irreversible ? 2 : 1));
    out.push_back(irreversible ? 0x42 : 0x40);
    for (uint32_t i = 0; i < bands; ++i) {
        out.push_back(0x40);
        if (irreversible) {
            out.push_back(0);
        }
    }

    // Reuse tile-packet bytes when the input contains SOD; otherwise use
    // the remaining fuzz bytes. Padding permits empty packet headers.
    size_t payloadStart = 65;
    for (size_t i = 65; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payloadStart = i + 2;
            break;
        }
    }
    size_t payloadEnd = size;
    if (payloadEnd >= payloadStart + 2 &&
        data[payloadEnd - 2] == 0xff && data[payloadEnd - 1] == 0xd9) {
        payloadEnd -= 2;
    }
    const uint32_t payloadSize =
        static_cast<uint32_t>(payloadEnd - payloadStart + 32);

    Put16(out, 0xff90);            // SOT
    Put16(out, 10);
    Put16(out, 0);                 // Tile zero
    Put32(out, 14 + payloadSize);  // SOT through tile data
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);            // SOD
    out.insert(out.end(), data + payloadStart, data + payloadEnd);
    out.insert(out.end(), 32, 0);
    Put16(out, 0xffd9);            // EOC
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > INT_MAX) {
        return 0;
    }

    // Exercise the single-tile fast path, and then a distinct tile-access
    // entry point, before the raw seed reaches its original decode call.
    std::vector<uint8_t> singleTile = MakeSingleTile(data, size);
    if (!singleTile.empty()) {
        DecodeBytes(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, false);
        DecodeBytes(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
    }

    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJP[] = {0x6a, 0x50, 0x20, 0x20};
    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
        memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2BoxJP) &&
               memcmp(data + 4, jp2BoxJP, sizeof(jp2BoxJP)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // The anchor is passed unchanged: no prefix is consumed or re-encoded.
    DecodeBytes(data, size, format, false);
    return 0;
}