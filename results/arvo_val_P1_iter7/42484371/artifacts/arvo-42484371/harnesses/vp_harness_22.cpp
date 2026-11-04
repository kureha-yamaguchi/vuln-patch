#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Run the reference harness byte-to-API mapping: the whole (data,size) blob is
// handed to GDALOpen via an in-memory file, then every band is checksum'd.
// This is the ANCHOR: the recorded PoC (an MRF/LERC blob) crashes here on the
// vulnerable build exactly as it does in the reference harness.
static void RunAnchor(const uint8_t *data, size_t size, const char *fname)
{
    VSILFILE* fp = VSIFileFromMemBuffer( fname,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen( fname, GA_ReadOnly );
    if( hDS )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1), &nBlockXSize,
                              &nBlockYSize );
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoCheckSum = false;
        }
        if( bDoCheckSum )
        {
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i+1);
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hDS)),
                                  std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }
        GDALClose(hDS);
    }
    VSIUnlink(fname);
}

// ---- Little helpers for building a tiled TIFF container (H8) ----
static void put16(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void put32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

// Emit one classic (little-endian) TIFF IFD entry (12 bytes).
static void putEntry(std::vector<uint8_t>& v, uint16_t tag, uint16_t type,
                     uint32_t count, uint32_t value)
{
    put16(v, tag);
    put16(v, type);
    put32(v, count);
    put32(v, value);
}

// Build a minimal TILED GeoTIFF whose tile geometry and compressed tile payload
// are driven by the fuzz bytes. This forces GTiffRasterBand::IReadBlock ->
// TIFFReadTile with attacker-controlled tile dimensions/payload sizes.
//
// Layout (little-endian classic TIFF):
//   [0..7]   header: II, 42, IFD offset = 8
//   [8..]    IFD
static void BuildTiledTiff(std::vector<uint8_t>& out,
                           const uint8_t *data, size_t size)
{
    // Carve controlling fields from the fuzz bytes. Give the fuzzer the full
    // range for width/height/tilesize so it can violate the
    // "tile payload matches declared geometry" assumption.
    uint32_t imgW  = 16, imgH = 16;
    uint16_t tileW = 16, tileH = 16;
    uint16_t bps = 8, spp = 1, compression = 1 /*none*/;

    if( size >= 2 )  imgW  = 1u + (data[0] | ((uint32_t)data[1] << 8)) % 4096u;
    if( size >= 4 )  imgH  = 1u + (data[2] | ((uint32_t)data[3] << 8)) % 4096u;
    if( size >= 6 )  tileW = (uint16_t)(16u * (1u + (data[4] % 8u)));   // multiple of 16
    if( size >= 7 )  tileH = (uint16_t)(16u * (1u + (data[5 % size] % 8u)));
    if( size >= 8 )  bps   = (uint16_t)((data[6 % size] & 1) ? 16 : 8);
    if( size >= 9 )  spp   = (uint16_t)(1 + (data[7 % size] % 3));
    // choose a handful of compressions the fuzzer can toggle
    if( size >= 10 )
    {
        static const uint16_t comps[] = { 1, 5 /*LZW*/, 8 /*deflate*/, 32773 /*packbits*/ };
        compression = comps[data[8 % size] % (sizeof(comps)/sizeof(comps[0]))];
    }

    // tile data: the remainder of the fuzz blob is the (single) tile payload.
    // Intentionally do NOT size it to match declared tile geometry — that is
    // exactly the mismatch H8 probes.
    const uint8_t *tileData = data;
    size_t tileDataLen = size;

    // header
    out.push_back('I'); out.push_back('I');
    put16(out, 42);
    put32(out, 8); // IFD offset

    // We'll place the IFD at offset 8; after the IFD + its next-offset we place
    // the tile offsets/counts arrays and the tile payload.
    const uint16_t nEntries = 12;
    // IFD size = 2 (count) + nEntries*12 + 4 (next IFD offset)
    uint32_t ifdSize = 2u + (uint32_t)nEntries * 12u + 4u;
    uint32_t afterIfd = 8u + ifdSize;

    // We have a single tile (strip-of-tiles collapsed to one tile for simplicity
    // of layout; libtiff still goes through the tiled path when TileWidth/Length
    // tags are present). Tile offset/count fit in the value field (count==1),
    // so no external arrays are needed.
    uint32_t tileOffset = afterIfd;
    uint32_t tileCount  = (uint32_t)tileDataLen;

    // Build the IFD. Tags must be in ascending order.
    // 256 ImageWidth, 257 ImageLength, 258 BitsPerSample, 259 Compression,
    // 262 PhotometricInterpretation, 277 SamplesPerPixel,
    // 322 TileWidth, 323 TileLength, 324 TileOffsets, 325 TileByteCounts,
    // 339 SampleFormat, 317 Predictor
    put16(out, nEntries);
    putEntry(out, 256, 3 /*SHORT*/, 1, imgW);          // ImageWidth
    putEntry(out, 257, 3, 1, imgH);                    // ImageLength
    putEntry(out, 258, 3, 1, bps);                     // BitsPerSample (spp==1 assumed inline)
    putEntry(out, 259, 3, 1, compression);            // Compression
    putEntry(out, 262, 3, 1, 1 /*BlackIsZero*/);      // Photometric
    putEntry(out, 277, 3, 1, 1 /*force 1 sample*/);   // SamplesPerPixel
    putEntry(out, 317, 3, 1, 1 /*no predictor*/);     // Predictor
    putEntry(out, 322, 3, 1, tileW);                  // TileWidth
    putEntry(out, 323, 3, 1, tileH);                  // TileLength
    putEntry(out, 324, 4 /*LONG*/, 1, tileOffset);    // TileOffsets
    putEntry(out, 325, 4, 1, tileCount);              // TileByteCounts
    putEntry(out, 339, 3, 1, 1 /*unsigned int*/);     // SampleFormat
    (void)spp;
    put32(out, 0); // next IFD offset

    // tile payload (remainder of fuzz bytes)
    out.insert(out.end(), tileData, tileData + tileDataLen);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- NEW ROUTE (H8): drive the same fuzz bytes through a tiled TIFF
    // container, reaching GTiffRasterBand::IReadBlock -> TIFFReadTile. We do
    // this FIRST so that on the FIXED build (where the LERC crash is gone) the
    // tiled-TIFF route is still explored. ----
    {
        std::vector<uint8_t> tiff;
        BuildTiledTiff(tiff, data, size);

        const char *tifName = "/vsimem/h8_tiled.tif";
        VSILFILE* fp = VSIFileFromMemBuffer( tifName, tiff.data(), tiff.size(),
                                             FALSE );
        if( fp )
            VSIFCloseL(fp);

        GDALDatasetH hDS = GDALOpen( tifName, GA_ReadOnly );
        if( hDS )
        {
            const int nBands = std::min(4, GDALGetRasterCount(hDS));
            int xs = GDALGetRasterXSize(hDS);
            int ys = GDALGetRasterYSize(hDS);
            // Bound the work so we stay fast, but still force tile decode via
            // IReadBlock (through the checksum raster IO path).
            if( nBands > 0 && xs > 0 && ys > 0 && (GIntBig)xs * ys < 32 * 1024 * 1024 )
            {
                for( int i = 0; i < nBands; i++ )
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, i+1);
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(2048, xs),
                                      std::min(2048, ys));
                }
            }
            GDALClose(hDS);
        }
        VSIUnlink(tifName);
    }

    // ---- ANCHOR: the reference harness's exact byte-to-API mapping. The
    // recorded PoC (MRF/LERC blob) reproduces the original crash here. ----
    RunAnchor(data, size, "/vsimem/test");

    return 0;
}