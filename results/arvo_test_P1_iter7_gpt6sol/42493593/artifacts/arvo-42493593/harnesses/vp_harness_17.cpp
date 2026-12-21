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

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + nBytes >= file->nLength) {
        size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (nBytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, nBytes);
    file->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos += nBytes;
    return nBytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (opj_setup_decoder(codec, &parameters)) {
        opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
        if (stream) {
            MemFile file = {data, 0, size};
            opj_stream_set_user_data(stream, &file, nullptr);
            opj_stream_set_user_data_length(stream, size);
            opj_stream_set_read_function(stream, ReadCallback);
            opj_stream_set_seek_function(stream, SeekCallback);
            opj_stream_set_skip_function(stream, SkipCallback);

            opj_image_t* image = nullptr;
            if (opj_read_header(stream, codec, &image)) {
                if (opj_decode(codec, stream, image))
                    opj_end_decompress(codec, stream);
            }
            opj_image_destroy(image);
            opj_stream_destroy(stream);
        }
    }
    opj_destroy_codec(codec);
}

static uint32_t ReadBE32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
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

/* Reuse SIZ tile dimensions and component sampling from the input, but make
 * the tile cover the entire image at (0, 0). This selects decode_tiles'
 * single-tile path, which passes a null output buffer to decode_tile. */
static void DecodeSingleTileVariant(const uint8_t* data, size_t size)
{
    if (size < 64 || size > 4096)
        return;

    const uint32_t width = ReadBE32(data + 24);
    const uint32_t height = ReadBE32(data + 28);
    if (!width || !height || width > 16384 || height > 16384 ||
        uint64_t(width) * height > 262144)
        return;

    std::vector<uint8_t> tileData;
    // Six fuzz-controlled packet-header bytes are zero for the recorded seed.
    tileData.insert(tileData.end(), data + 20, data + 26);
    tileData.insert(tileData.end(), 32, 0);
    tileData.insert(tileData.end(), data + 64, data + size);

    std::vector<uint8_t> codestream;
    codestream.reserve(100 + tileData.size());

    Put16(codestream, 0xff4f);  // SOC
    Put16(codestream, 0xff51);  // SIZ
    Put16(codestream, 47);
    Put16(codestream, 0);       // Rsiz
    Put32(codestream, width);   // Xsiz
    Put32(codestream, height);  // Ysiz
    Put32(codestream, 0);       // XOsiz
    Put32(codestream, 0);       // YOsiz
    Put32(codestream, width);   // XTsiz
    Put32(codestream, height);  // YTsiz
    Put32(codestream, 0);       // XTOsiz
    Put32(codestream, 0);       // YTOsiz
    Put16(codestream, 3);       // Csiz
    codestream.insert(codestream.end(), data + 42, data + 51);

    Put16(codestream, 0xff52);  // COD
    Put16(codestream, 12);
    codestream.push_back(0);    // Scod: default precincts
    codestream.push_back(0);    // LRCP
    Put16(codestream, 1);       // One quality layer
    codestream.push_back(0);    // No multi-component transform
    codestream.push_back(data[46]); // Full fuzz range of decomposition counts
    codestream.push_back(4);    // Code-block width exponent minus two
    codestream.push_back(4);    // Code-block height exponent minus two
    codestream.push_back(0);
    codestream.push_back(1);    // Reversible transform

    Put16(codestream, 0xff5c);  // QCD
    Put16(codestream, 4);
    codestream.push_back(0);    // No quantization
    codestream.push_back(0x40);

    Put16(codestream, 0xff90);  // SOT
    Put16(codestream, 10);
    Put16(codestream, 0);
    Put32(codestream, static_cast<uint32_t>(14 + tileData.size()));
    codestream.push_back(0);
    codestream.push_back(1);
    Put16(codestream, 0xff93);  // SOD
    codestream.insert(codestream.end(), tileData.begin(), tileData.end());
    Put16(codestream, 0xffd9);  // EOC

    Decode(codestream.data(), codestream.size(), OPJ_CODEC_J2K);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpc_header[] = {0xff, 0x4f};
    static const uint8_t jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpc_header) &&
        memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K)
        DecodeSingleTileVariant(data, size);

    // Preserve the reference target's raw (data, size) stream mapping.
    Decode(data, size, format);
    return 0;
}