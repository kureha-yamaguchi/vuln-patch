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

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user)
{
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

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream)
        return;

    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t* codec = opj_create_decompress(format);
    if (codec) {
        opj_set_error_handler(codec, ErrorCallback, nullptr);
        opj_set_warning_handler(codec, WarningCallback, nullptr);
        opj_set_info_handler(codec, InfoCallback, nullptr);

        opj_dparameters_t parameters;
        opj_set_default_decoder_parameters(&parameters);
        if (opj_setup_decoder(codec, &parameters)) {
            opj_image_t* image = nullptr;
            if (opj_read_header(stream, codec, &image) && image) {
                if (opj_decode(codec, stream, image))
                    opj_end_decompress(codec, stream);
            }
            if (image)
                opj_image_destroy(image);
        }
        opj_destroy_codec(codec);
    }
    opj_stream_destroy(stream);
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

static uint32_t Get32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void DecodeSingleTileVariant(const uint8_t* data, size_t size)
{
    if (size < 64)
        return;

    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);

    // Limit work, not the values written into any attempted codestream.
    if (!width || !height || uint64_t(width) * height > 131072)
        return;

    const size_t payload_size = size - 64;
    if (payload_size > 4096)
        return;

    std::vector<uint8_t> codestream;
    codestream.reserve(128 + payload_size);

    Put16(codestream, 0xff4f); // SOC
    Put16(codestream, 0xff51); // SIZ
    Put16(codestream, 41);     // One component
    Put16(codestream, 0);      // Rsiz
    Put32(codestream, width);
    Put32(codestream, height);
    Put32(codestream, 0);      // Image origin
    Put32(codestream, 0);
    Put32(codestream, width);  // Exactly one tile at origin zero
    Put32(codestream, height);
    Put32(codestream, 0);      // Tile origin
    Put32(codestream, 0);
    Put16(codestream, 1);      // Csiz
    codestream.push_back(data[45]); // Component precision and signedness
    codestream.push_back(data[46]); // Horizontal sampling
    codestream.push_back(data[47]); // Vertical sampling

    Put16(codestream, 0xff52); // COD
    Put16(codestream, 12);
    codestream.push_back(0);  // No explicit precinct sizes
    codestream.push_back(0);  // LRCP
    Put16(codestream, 1);     // One quality layer
    codestream.push_back(0);  // No MCT
    codestream.push_back(data[62]); // Number of decompositions
    codestream.push_back(4);  // Code-block width exponent
    codestream.push_back(4);  // Code-block height exponent
    codestream.push_back(0);  // Code-block style
    codestream.push_back(data[47] & 1); // Transform

    Put16(codestream, 0xff5c); // QCD
    Put16(codestream, 4);
    codestream.push_back(0x40);
    codestream.push_back(0x40);

    Put16(codestream, 0xff90); // SOT
    Put16(codestream, 10);
    Put16(codestream, 0);      // Tile zero
    Put32(codestream, static_cast<uint32_t>(14 + 4 + payload_size + 40));
    codestream.push_back(0);
    codestream.push_back(1);
    Put16(codestream, 0xff93); // SOD

    // Empty packets give the seed a route through tile decoding; subsequent
    // packet bytes are supplied directly by mutations of the fuzz input.
    codestream.insert(codestream.end(), 4, 0);
    codestream.insert(codestream.end(), data + 64, data + size);
    codestream.insert(codestream.end(), 40, 0);
    Put16(codestream, 0xffd9); // EOC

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

    // Exercise the constructed single-tile path before the anchored call.
    if (format == OPJ_CODEC_J2K)
        DecodeSingleTileVariant(data, size);

    // Preserve the reference target's raw, full-length input mapping and
    // default decoder settings for the recorded PoC.
    Decode(data, size, format);
    return 0;
}