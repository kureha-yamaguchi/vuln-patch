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

// H5: MRF container geometry mismatch vs embedded LERC2 header.
//
// Route into the region: build an .mrf XML whose <Raster>/<PageSize> geometry
// and datatype are carved from the fuzz bytes, an index file, and a data file
// whose payload is the (anchored) LERC2 blob carved from the fuzz bytes. Then
// GDALOpen the .mrf and drive GDALChecksumImage, which goes
//   GDALChecksumImage -> GDALRasterIO -> RasterIO -> IRasterIO
//     -> GetLockedBlockRef -> GDALMRFRasterBand::IReadBlock (alloc dst)
//     -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
//
// The controlling fields (MRF pagesize X/Y/datatype and raster X/Y) are taken
// straight from the fuzz bytes and NOT clamped to match the embedded LERC2
// header, so the MRF-vs-LERC geometry mismatch assumption is exercised.

static const char* kMrfName   = "/vsimem/h5_test.mrf";
static const char* kDataName  = "/vsimem/h5_test.lrc";
static const char* kIdxName   = "/vsimem/h5_test.idx";

static void WriteMemFile(const char* name, const void* buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        name, reinterpret_cast<GByte*>(const_cast<void*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);
}

static const char* DTypeName(unsigned v)
{
    switch( v % 7 )
    {
        case 0: return "Byte";
        case 1: return "UInt16";
        case 2: return "Int16";
        case 3: return "Int32";
        case 4: return "UInt32";
        case 5: return "Float32";
        default:return "Float64";
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if( !initialized )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        initialized = true;
    }

    // Need a small header of control bytes, then the LERC2 blob payload.
    // Layout: [rasterX:2][rasterY:2][pageX:2][pageY:2][dtcode:1] then payload.
    const size_t kHdr = 9;
    if( size < kHdr + 1 )
        return 0;

    unsigned rasterX = (unsigned)data[0] | ((unsigned)data[1] << 8);
    unsigned rasterY = (unsigned)data[2] | ((unsigned)data[3] << 8);
    unsigned pageX   = (unsigned)data[4] | ((unsigned)data[5] << 8);
    unsigned pageY   = (unsigned)data[6] | ((unsigned)data[7] << 8);
    unsigned dtcode  = data[8];

    // Give libFuzzer the whole range but keep MRF open cheap: bound to sane,
    // non-zero container dims so GDALOpen doesn't bail trivially, yet still let
    // page geometry differ from whatever the embedded LERC2 header declares.
    rasterX = (rasterX % 512) + 1;
    rasterY = (rasterY % 512) + 1;
    pageX   = (pageX   % 512) + 1;
    pageY   = (pageY   % 512) + 1;

    const char* dtName = DTypeName(dtcode);

    // The payload is the LERC2 blob. This is the anchor: pass the fuzz bytes
    // through unmodified as the data-file content, so the recorded PoC's
    // "Lerc2 Cnt..." header lands straight in LERC_Band::Decompress.
    const uint8_t* payload = data + kHdr;
    size_t payloadLen = size - kHdr;

    // Build the .mrf XML in a buffer that outlives the whole function and is
    // copied into VSI memory with FALSE ownership (GDAL does not own our heap;
    // we keep it alive until after GDALClose, then free it).
    char* xml = static_cast<char*>(CPLMalloc(2048));
    int n = snprintf(xml, 2048,
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%u\" y=\"%u\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>%s</DataType>"
            "<PageSize x=\"%u\" y=\"%u\" c=\"1\"/>"
          "</Raster>"
          "<DataValues/>"
          "<Rsets/>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%u\" maxy=\"%u\"/>"
          "</GeoTags>"
          "<CachedSource>"
            "<Source>%s</Source>"
          "</CachedSource>"
        "</MRF_META>",
        rasterX, rasterY, dtName, pageX, pageY,
        rasterX, rasterY, kDataName);
    if( n <= 0 )
    {
        CPLFree(xml);
        return 0;
    }
    size_t xmlLen = (size_t)n;

    // Build an index file. The .idx holds 16 bytes per page: 8 byte offset,
    // 8 byte size (big-endian). We point the single (first) page at offset 0
    // of the data file with size = payloadLen, so IReadBlock reads our blob.
    // Provide enough entries for several pages so any block index resolves.
    unsigned nPagesX = (rasterX + pageX - 1) / pageX;
    unsigned nPagesY = (rasterY + pageY - 1) / pageY;
    if( nPagesX == 0 ) nPagesX = 1;
    if( nPagesY == 0 ) nPagesY = 1;
    // Clamp total pages to keep index small and open fast.
    unsigned nPages = nPagesX * nPagesY;
    if( nPages > 4096 ) nPages = 4096;

    size_t idxLen = (size_t)nPages * 16;
    unsigned char* idx = static_cast<unsigned char*>(CPLCalloc(idxLen ? idxLen : 16, 1));
    if( idxLen == 0 ) idxLen = 16;

    // Fill every page entry to point at the same blob (offset 0, size payloadLen).
    GUIntBig off = 0;
    GUIntBig sz  = (GUIntBig)payloadLen;
    for( unsigned i = 0; i < nPages; i++ )
    {
        unsigned char* e = idx + (size_t)i * 16;
        for( int b = 0; b < 8; b++ )
            e[b]     = (unsigned char)((off >> (8 * (7 - b))) & 0xFF);
        for( int b = 0; b < 8; b++ )
            e[8 + b] = (unsigned char)((sz  >> (8 * (7 - b))) & 0xFF);
    }

    // Register the three in-memory files. GDAL does not take ownership of our
    // buffers (FALSE), so they must stay alive until after GDALClose + unlink.
    WriteMemFile(kDataName, payload, payloadLen);
    WriteMemFile(kIdxName,  idx, idxLen);
    WriteMemFile(kMrfName,  xml, xmlLen);

    GDALDatasetH hDS = GDALOpen(kMrfName, GA_ReadOnly);
    if( hDS )
    {
        int nBands = GDALGetRasterCount(hDS);
        nBands = std::min(4, nBands);
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if( !hBand )
                continue;

            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            if( by <= 0 ) by = 1;
            // Avoid absurdly large per-call work.
            if( bx > 0 && bx <= 10 * 1024 * 1024 / by )
            {
                int xs = std::min(1024, GDALGetRasterXSize(hDS));
                int ys = std::min(1024, GDALGetRasterYSize(hDS));
                if( xs > 0 && ys > 0 )
                {
                    // Primary route into the region (anchor): drives
                    // IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode.
                    GDALChecksumImage(hBand, 0, 0, xs, ys);

                    // Alternate route not used by the reference harness:
                    // ComputeRasterMinMax also goes through GetLockedBlockRef
                    // -> IReadBlock, exercising the same decode-into-fixed-
                    // buffer path via a different public entry point.
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }
            }
        }
        GDALClose(hDS);
    }

    // Now that GDAL no longer holds the dataset, unlink the vsimem files
    // (drops GDAL's references) and only then free our backing buffers.
    VSIUnlink(kMrfName);
    VSIUnlink(kIdxName);
    VSIUnlink(kDataName);

    CPLFree(xml);
    CPLFree(idx);

    return 0;
}