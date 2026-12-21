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

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void* pUserData)
{
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    if (memFile->nCurPos >= memFile->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    memFile->nCurPos += nBytes;
    return nBytes;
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

/* Build a separate, origin-zero, single-tile codestream. The original
 * input is never modified or consumed by this construction. */
static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 64) {
        return out;
    }

    const uint32_t width = ReadBE32(data + 8);
    const uint32_t height = ReadBE32(data + 28);
    if (width == 0 || height == 0 ||
        uint64_t(width) * height > 1024u * 1024u) {
        return out; // Bound work, without changing either fuzzed coordinate.
    }

    const uint8_t soc[] = {0xff, 0x4f};
    out.insert(out.end(), soc, soc + sizeof(soc));

    Put16(out, 0xff51); // SIZ
    Put16(out, 47);     // 38 bytes plus three component descriptors
    Put16(out, 2);      // Rsiz
    Put32(out, width);  // Xsiz
    Put32(out, height); // Ysiz
    Put32(out, 0);      // XOsiz
    Put32(out, 0);      // YOsiz
    Put32(out, width);  // XTsiz: exactly one tile
    Put32(out, height); // YTsiz
    Put32(out, 0);      // XTOsiz
    Put32(out, 0);      // YTOsiz
    Put16(out, 3);
    out.insert(out.end(), data + 42, data + 51); // Ssiz, XRsiz, YRsiz

    Put16(out, 0xff52); // COD
    Put16(out, 12);
    out.push_back(0);            // Scod
    out.push_back(0);            // LRCP
    Put16(out, 1);               // One quality layer
    out.push_back(0);            // No MCT
    out.push_back(data[61]);     // Number of decomposition levels
    out.push_back(4);            // Code-block width exponent minus two
    out.push_back(4);            // Code-block height exponent minus two
    out.push_back(0);            // Code-block style
    out.push_back(data[49] & 1); // DWT transform

    Put16(out, 0xff5c); // QCD
    Put16(out, 4);
    out.push_back(0x40);
    out.push_back(0x40);

    size_t payloadStart = 64;
    for (size_t i = 51; i + 1 < size; ++i) {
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
    const size_t payloadSize =
        payloadStart < payloadEnd ? payloadEnd - payloadStart : 0;
    const size_t copied = payloadSize < 1024 ? payloadSize : 1024;

    Put16(out, 0xff90); // SOT
    Put16(out, 10);
    Put16(out, 0);      // Tile index
    Put32(out, static_cast<uint32_t>(14 + copied + 48));
    out.push_back(0);   // Tile-part index
    out.push_back(1);   // One tile part
    Put16(out, 0xff93); // SOD
    if (copied) {
        out.insert(out.end(), data + payloadStart, data + payloadStart + copied);
    }
    out.insert(out.end(), 48, 0); // Space for empty packet headers
    Put16(out, 0xffd9);           // EOC
    return out;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format,
                   bool inspectSingleTile)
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
        bool decode = true;
        if (inspectSingleTile) {
            opj_codestream_info_v2_t* info = opj_get_cstr_info(codec);
            if (info) {
                decode = info->tw == 1 && info->th == 1 &&
                         info->tx0 == 0 && info->ty0 == 0;
                opj_destroy_cstr_info(&info);
            }
        }
        if (decode && opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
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

    // Exercise the single-tile header and decode route before the anchored
    // decode, which crashes immediately on the recorded vulnerable input.
    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> singleTile = MakeSingleTile(data, size);
        if (!singleTile.empty()) {
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
        }
    }

    // Preserve the reference harness's raw, unsplit bytes-to-stream mapping.
    Decode(data, size, format, false);
    return 0;
}