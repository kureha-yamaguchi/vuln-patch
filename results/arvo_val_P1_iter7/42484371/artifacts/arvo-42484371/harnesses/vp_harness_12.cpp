#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H5: MRF container geometry mismatch vs embedded LERC2 header.
//
// Route: build an in-memory MRF dataset whose .mrf XML declares a page/raster
// geometry, plus an index (.idx) and a data (.lerc) file carrying the raw
// fuzz bytes (whose first bytes are the Lerc2 blob the recorded PoC shaped).
// Then open the MRF through the public GDAL API and drive the band through
// several public entry points that all funnel into GDALMRFRasterBand::IReadBlock
// -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
//
// The XML numbers (pageX/pageY/rasterX/rasterY/datatype) are carved from the
// fuzz input and NOT clamped to match the embedded LERC2 header geometry, so
// the MRF page geometry and the LERC header geometry can disagree — exactly
// the assumption H5 targets.

// Build the MRF XML header. datatype index selects among a small set.
static std::string BuildMRF(int rasterX, int rasterY, int pageX, int pageY,
                            const char* dtName, GIntBig dataSize)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
            "<Compression>LERC</Compression>"
            "<DataType>%s</DataType>"
          "</Raster>"
          "<DataValues/>"
          "<Rsets model=\"uniform\"/>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
          "</GeoTags>"
          "<CachedSource>"
            "<Source>/vsimem/mrf_h5.lerc</Source>"
          "</CachedSource>"
        "</MRF_META>",
        rasterX, rasterY, pageX, pageY, dtName, rasterX, rasterY);
    (void)dataSize;
    return std::string(buf);
}

// Write an index file: one tile entry = 16 bytes big-endian (offset, size).
static void WriteIdx(const char* name, GIntBig offset, GIntBig size)
{
    unsigned char rec[16];
    for (int i = 0; i < 8; i++)
        rec[i] = (unsigned char)((offset >> (8 * (7 - i))) & 0xff);
    for (int i = 0; i < 8; i++)
        rec[8 + i] = (unsigned char)((size >> (8 * (7 - i))) & 0xff);
    VSILFILE* fp = VSIFileFromMemBuffer(name, rec, sizeof(rec), FALSE);
    if (fp) VSIFCloseL(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }

    // Need some header bytes to carve geometry, plus the LERC blob payload.
    if (size < 12)
        return 0;

    // Carve controlling geometry fields from the first bytes. These feed the
    // MRF XML and are deliberately NOT forced to match the embedded Lerc2
    // header geometry (the whole point of H5).
    int pageX  = 1 + (int)(data[0]);                 // 1..256
    int pageY  = 1 + (int)(data[1]);                 // 1..256
    int rasterX = pageX;                             // single page across
    int rasterY = pageY;                             // single page down
    // Let a couple of bytes perturb the raster vs page relationship.
    rasterX += (int)(data[2]);                       // widen raster beyond page
    rasterY += (int)(data[3]);

    // Choose a datatype whose element size can differ from what the LERC
    // header claims — multiplies any overread (H1/H5 interaction).
    static const char* const kDTypes[] = {
        "Byte", "UInt16", "Int16", "Int32", "UInt32", "Float32", "Float64"
    };
    const char* dtName = kDTypes[data[4] % 7];

    // The remainder of the fuzz input is the raw LERC data blob (the PoC's
    // "Lerc2 Cnt..." bytes land here unchanged).
    const uint8_t* payload = data + 5;
    size_t payloadLen = size - 5;

    // Data file: the LERC blob.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            "/vsimem/mrf_h5.lerc",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(payload)),
            payloadLen, FALSE);
        if (!fp)
            return 0;
        VSIFCloseL(fp);
    }

    // Index file: single tile, offset 0, size = payloadLen.
    WriteIdx("/vsimem/mrf_h5.idx", 0, (GIntBig)payloadLen);

    // The MRF XML.
    {
        std::string mrf = BuildMRF(rasterX, rasterY, pageX, pageY, dtName,
                                   (GIntBig)payloadLen);
        VSILFILE* fp = VSIFileFromMemBuffer(
            "/vsimem/mrf_h5.mrf",
            reinterpret_cast<GByte*>(const_cast<char*>(mrf.c_str())),
            mrf.size(), FALSE);
        if (fp) VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen("/vsimem/mrf_h5.mrf", GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 0 && ys > 0 && xs <= 4096 && ys <= 4096)
                {
                    // Route 1: checksum — the PoC's path, but reached via the
                    // MRF container with mismatched geometry.
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(1024, xs),
                                      std::min(1024, ys));

                    // Route 2: ComputeRasterMinMax — a DIFFERENT public entry
                    // (GDALRasterBand::ComputeRasterMinMax -> GetLockedBlockRef
                    //  -> IReadBlock -> Decompress). Not exercised by prior set.
                    double adfMinMax[2];
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

                    // Route 3: GetHistogram — another distinct public entry
                    // that reaches GetLockedBlockRef/IReadBlock.
                    GUIntBig anHist[16];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 16, anHist,
                                             FALSE, FALSE, NULL, NULL);

                    // Route 4: a direct RasterIO read of the first block, so
                    // we drive the decode path even when the higher-level
                    // routines reject the geometry early.
                    int bx = 0, by = 0;
                    GDALGetBlockSize(hBand, &bx, &by);
                    if (bx > 0 && by > 0 &&
                        (GIntBig)bx * by <= 16 * 1024 * 1024)
                    {
                        GDALDataType dt = GDALGetRasterDataType(hBand);
                        int dsz = GDALGetDataTypeSizeBytes(dt);
                        if (dsz > 0)
                        {
                            size_t need = (size_t)std::min(bx, xs) *
                                          (size_t)std::min(by, ys) *
                                          (size_t)dsz;
                            if (need > 0 && need <= 16 * 1024 * 1024)
                            {
                                void* p = VSIMalloc(need);
                                if (p)
                                {
                                    GDALRasterIO(hBand, GF_Read, 0, 0,
                                                 std::min(bx, xs),
                                                 std::min(by, ys),
                                                 p,
                                                 std::min(bx, xs),
                                                 std::min(by, ys),
                                                 dt, 0, 0);
                                    VSIFree(p);
                                }
                            }
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink("/vsimem/mrf_h5.mrf");
    VSIUnlink("/vsimem/mrf_h5.idx");
    VSIUnlink("/vsimem/mrf_h5.lerc");

    return 0;
}