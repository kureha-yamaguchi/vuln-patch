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

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool selected_tile)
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

    MemFile memFile = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }
    opj_stream_set_user_data(stream, &memFile, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image)) {
        if (selected_tile) {
            opj_get_decoded_tile(codec, stream, image, 0);
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t ReadBE32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void WriteBE32(std::vector<uint8_t>& bytes, size_t at, uint32_t value)
{
    bytes[at] = uint8_t(value >> 24);
    bytes[at + 1] = uint8_t(value >> 16);
    bytes[at + 2] = uint8_t(value >> 8);
    bytes[at + 3] = uint8_t(value);
}

/*
 * Preserve the seed's COD, QCD and tile payload. Change its SIZ geometry
 * into one origin-zero tile, then make its sole tile part describe that tile.
 * Component sampling and the transform settings remain fuzz-controlled.
 */
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 60 || size > (1U << 18) ||
        data[0] != 0xff || data[1] != 0x4f ||
        data[2] != 0xff || data[3] != 0x51) {
        return false;
    }

    const size_t lsiz = (size_t(data[4]) << 8) | data[5];
    if (lsiz < 41 || (lsiz - 38) % 3 != 0 ||
        lsiz > size - 4) {
        return false;
    }

    const uint32_t width = ReadBE32(data + 8);
    const uint32_t height = ReadBE32(data + 12);
    if (!width || !height ||
        uint64_t(width) * height > (1U << 18)) {
        return false;
    }

    out.clear();
    out.push_back(0xff);
    out.push_back(0x4f);
    out.push_back(0xff);
    out.push_back(0x51);
    out.insert(out.end(), data + 4, data + 4 + lsiz);
    out.insert(out.end(), data + 4 + lsiz, data + size);

    /* SIZ offsets are measured from the beginning of the codestream. */
    for (size_t i = 16; i < 24; ++i) {
        out[i] = 0;                 // XOsiz, YOsiz
    }
    WriteBE32(out, 24, width);    // XTsiz
    WriteBE32(out, 28, height);   // YTsiz
    for (size_t i = 32; i < 40; ++i) {
        out[i] = 0;                 // XTOsiz, YTOsiz
    }

    size_t sot = out.size();
    for (size_t i = 4 + lsiz; i + 12 <= out.size(); ++i) {
        if (out[i] == 0xff && out[i + 1] == 0x90 &&
            out[i + 2] == 0x00 && out[i + 3] == 0x0a) {
            sot = i;
            break;
        }
    }
    if (sot == out.size()) {
        return false;
    }

    if (out.size() < 2 ||
        out[out.size() - 2] != 0xff || out[out.size() - 1] != 0xd9) {
        out.push_back(0xff);
        out.push_back(0xd9);
    }

    out[sot + 4] = 0;               // Isot: tile zero
    out[sot + 5] = 0;
    WriteBE32(out, sot + 6, uint32_t(out.size() - sot - 2));
    out[sot + 10] = 0;              // TPsot
    out[sot + 11] = 1;              // TNsot
    return true;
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

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> singleTile;
        if (MakeSingleTile(data, size, singleTile)) {
            // Exercise the one-tile opj_decode fast path before the seed's
            // original whole-image decode can encounter its known fault.
            Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, false);
        }

        // An independent decoder takes the tile-selection entry path.
        Decode(data, size, format, true);
    }

    // Keep the reference target's raw (data, size) stream and default decode.
    Decode(data, size, format, false);
    return 0;
}