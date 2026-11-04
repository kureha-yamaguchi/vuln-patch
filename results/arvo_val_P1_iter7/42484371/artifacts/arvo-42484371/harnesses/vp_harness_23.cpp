#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H8: TIFFReadTile sibling route.
// Build a minimal tiled little-endian TIFF in the harness, splice fuzz bytes
// into tile geometry + tile payload, then drive GDALChecksumImage ->
// GTiffRasterBand::IReadBlock -> TIFFReadTile. Fuzzer owns the tile dimensions
// and compressed/raw tile data so it can violate the "tile buffer is big enough
// for the decoded/raw tile" assumption shared with the LERC ReadTile bug.
//
// Primary anchor: the raw PoC bytes are ALSO fed unchanged to GDALOpen first
// (same byte-to-API mapping as the reference harness), so the recorded LERC/MRF
// PoC still reaches its crash site through this harness.

static void le16(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}

static void le32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

// Emit one 12-byte IFD entry (LONG value inline).
static void ifd_entry_long(std::vector<uint8_t>& v, uint16_t tag, uint32_t val)
{
    le16(v, tag);
    le16(v, 4 /*LONG*/);
    le32(v, 1 /*count*/);
    le32(v, val);
}

static void ifd_entry_short(std::vector<uint8_t>& v, uint16_t tag, uint16_t val)
{
    le16(v, tag);
    le16(v, 3 /*SHORT*/);
    le32(v, 1 /*count*/);
    le16(v, val);
    le16(v, 0 /*pad*/);
}

// Build a tiled TIFF. imageW/H, tileW/H come from fuzzer; tileData is spliced in
// as a single tile's payload. We declare one tile (TileOffsets/TileByteCounts
// single values) so the raster is a 1x1 tile grid of the given tile size.
static std::vector<uint8_t> build_tiled_tiff(uint32_t imageW, uint32_t imageH,
                                             uint32_t tileW, uint32_t tileH,
                                             uint16_t bps, uint16_t compression,
                                             const uint8_t* tileData,
                                             size_t tileDataLen)
{
    std::vector<uint8_t> out;

    // Header
    out.push_back('I'); out.push_back('I');   // little-endian
    le16(out, 42);                            // magic
    le32(out, 8);                             // offset to first IFD

    // We will place the IFD right after the header, then the tile data after it.
    const uint16_t nEntries = 11;
    const uint32_t ifdOffset = 8;
    const uint32_t ifdSize = 2 + nEntries * 12 + 4;
    const uint32_t tileDataOffset = ifdOffset + ifdSize;

    std::vector<uint8_t> ifd;
    le16(ifd, nEntries);
    ifd_entry_long (ifd, 256, imageW);        // ImageWidth
    ifd_entry_long (ifd, 257, imageH);        // ImageLength
    ifd_entry_short(ifd, 258, bps);           // BitsPerSample
    ifd_entry_short(ifd, 259, compression);   // Compression
    ifd_entry_short(ifd, 262, 1);             // Photometric = BlackIsWhite
    ifd_entry_short(ifd, 277, 1);             // SamplesPerPixel
    ifd_entry_long (ifd, 322, tileW);         // TileWidth
    ifd_entry_long (ifd, 323, tileH);         // TileLength
    ifd_entry_long (ifd, 324, tileDataOffset);// TileOffsets (single tile)
    ifd_entry_long (ifd, 325, (uint32_t)tileDataLen); // TileByteCounts
    ifd_entry_short(ifd, 339, 1);             // SampleFormat = unsigned int
    le32(ifd, 0);                             // next IFD offset = 0

    out.insert(out.end(), ifd.begin(), ifd.end());
    if (tileDataLen)
        out.insert(out.end(), tileData, tileData + tileDataLen);

    return out;
}

static void run_checksum(GDALDatasetH hDS)
{
    if (!hDS)
        return;
    const int nBands = std::min(4, GDALGetRasterCount(hDS));
    bool bDoCheckSum = true;
    if (nBands > 0)
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if (nBlockYSize == 0 ||
            nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
            bDoCheckSum = false;
    }
    if (bDoCheckSum)
    {
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        initialized = true;
    }

    // ---------------------------------------------------------------------
    // ANCHOR: feed the raw PoC bytes unchanged to GDALOpen, same byte-to-API
    // mapping as the reference harness. This preserves the recorded MRF/LERC
    // crash path (GDALChecksumImage -> ... -> Lerc2::ReadTile).
    // ---------------------------------------------------------------------
    {
        const char* kAnchor = "/vsimem/anchor.bin";
        VSILFILE* fp = VSIFileFromMemBuffer(
            kAnchor,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE);
        VSIFCloseL(fp);
        GDALDatasetH hDS = GDALOpen(kAnchor, GA_ReadOnly);
        if (hDS)
        {
            run_checksum(hDS);
            GDALClose(hDS);
        }
        VSIUnlink(kAnchor);
    }

    // ---------------------------------------------------------------------
    // EXPLORE (H8): build a tiled TIFF container around the fuzz bytes, driving
    // the parallel tile reader TIFFReadTile with fuzzer-controlled tile geometry
    // and tile payload. The controlling fields (image/tile dims, bps,
    // compression) are carved from the first bytes and NOT clamped to safe
    // ranges, so the fuzzer can make the declared tile geometry disagree with
    // the raw/decoded tile payload size.
    // ---------------------------------------------------------------------
    if (size >= 14)
    {
        const uint8_t* p = data;
        uint32_t imageW = (uint32_t)((p[0] << 8) | p[1]);
        uint32_t imageH = (uint32_t)((p[2] << 8) | p[3]);
        uint32_t tileW  = (uint32_t)((p[4] << 8) | p[5]);
        uint32_t tileH  = (uint32_t)((p[6] << 8) | p[7]);
        uint16_t bps    = (uint16_t)(((p[8] << 8) | p[9]));
        uint16_t comp   = (uint16_t)(((p[10] << 8) | p[11]));

        // Tile dimensions in TIFF must be multiples of 16; nudge them so the
        // tile reader actually accepts the geometry, while still letting the
        // byte-count / payload mismatch be the fuzzed variable.
        tileW = (tileW & 0xFFFF);
        tileH = (tileH & 0xFFFF);
        if (tileW == 0) tileW = 16;
        if (tileH == 0) tileH = 16;
        tileW = ((tileW + 15) / 16) * 16;
        tileH = ((tileH + 15) / 16) * 16;
        if (tileW > 2048) tileW = 2048;
        if (tileH > 2048) tileH = 2048;

        // Keep image dimensions modest so decode work stays small/fast, but let
        // the fuzzer drive them within a range.
        imageW = (imageW % 4096) + 1;
        imageH = (imageH % 4096) + 1;

        // Restrict bits-per-sample to values GTiff/libtiff handle, but still
        // fuzzer-chosen so the raw tile size assumption varies.
        static const uint16_t bpsChoices[] = {8, 16, 32, 64};
        bps = bpsChoices[bps % 4];

        // Compression: 1 = none (raw tile path), others exercise codec paths.
        static const uint16_t compChoices[] = {1, 5, 8, 32773};
        comp = compChoices[comp % 4];

        const uint8_t* tilePayload = data + 12;
        size_t tilePayloadLen = size - 12;

        std::vector<uint8_t> tiff = build_tiled_tiff(
            imageW, imageH, tileW, tileH, bps, comp,
            tilePayload, tilePayloadLen);

        const char* kTiff = "/vsimem/tiled.tif";
        VSILFILE* fp = VSIFileFromMemBuffer(
            kTiff,
            reinterpret_cast<GByte*>(tiff.data()),
            tiff.size(), FALSE);
        VSIFCloseL(fp);

        GDALDatasetH hDS = GDALOpen(kTiff, GA_ReadOnly);
        if (hDS)
        {
            run_checksum(hDS);
            GDALClose(hDS);
        }
        VSIUnlink(kTiff);
    }

    return 0;
}