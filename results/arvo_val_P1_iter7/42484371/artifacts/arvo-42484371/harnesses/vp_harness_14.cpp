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

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Build an MRF XML header. Geometry fields are fuzzer-controlled so they can
// disagree with the embedded LERC2 header (H5: container vs embedded geometry).
static std::string BuildMRF(int rasterX, int rasterY, int pageX, int pageY,
                            const char *dataFile, const char *idxFile)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
        "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
        "<Compression>LERC</Compression>"
        "<DataType>Byte</DataType>"
        "<DataFile>%s</DataFile>"
        "<IndexFile>%s</IndexFile>"
        "</Raster>"
        "<Rsets model=\"uniform\" />"
        "<GeoTags>"
        "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
        "</GeoTags>"
        "</MRF_META>",
        rasterX, rasterY, pageX, pageY, dataFile, idxFile,
        rasterX, rasterY);
    return std::string(buf);
}

// Write a big-endian 64-bit value into an 8-byte field.
static void PutBE64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[7 - i] = (uint8_t)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 8)
        return 0;

    // Carve the controlling geometry fields from the first bytes, giving the
    // fuzzer the whole range (no clamping to "safe" values). These are the
    // MRF container geometry that may disagree with the embedded LERC2 header.
    // Keep them bounded only enough to avoid the harness itself OOMing on a
    // deliberately huge allocation BEFORE reaching the decode path.
    uint32_t g0 = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    uint32_t g1 = (uint32_t)data[2] | ((uint32_t)data[3] << 8);
    uint32_t g2 = (uint32_t)data[4] | ((uint32_t)data[5] << 8);
    uint32_t g3 = (uint32_t)data[6] | ((uint32_t)data[7] << 8);

    // Raster and page geometry. Keep modest to avoid giant block buffers, but
    // still let them diverge from the LERC header which is parsed from the blob.
    int pageX = (int)(g0 % 512u) + 1;
    int pageY = (int)(g1 % 512u) + 1;
    int rasterX = (int)(g2 % 512u) + 1;
    int rasterY = (int)(g3 % 512u) + 1;

    // The LERC2 blob is the WHOLE fuzz input, exactly as the reference harness
    // feeds (data,size) to GDALOpen — preserving the PoC byte-to-API mapping.
    // In the MRF route this blob is the tile data file.
    const char *mrfName = "/vsimem/h5.mrf";
    const char *datName = "/vsimem/h5.lrc";
    const char *idxName = "/vsimem/h5.idx";

    // Data file: the raw fuzz bytes (the LERC2 blob).
    {
        void *blob = CPLMalloc(size ? size : 1);
        if (size)
            memcpy(blob, data, size);
        VSILFILE *fp = VSIFileFromMemBuffer(datName,
                                            reinterpret_cast<GByte *>(blob),
                                            size, TRUE /*take ownership*/);
        if (!fp)
        {
            CPLFree(blob);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // Index file: one 16-byte entry (offset, size) big-endian pointing at the
    // whole data blob. The size here feeds tinfo.size in IReadBlock, bounded
    // only by <= pbsize*2 downstream — exactly the unchecked value of interest.
    {
        const size_t idxLen = 16;
        uint8_t *idx = reinterpret_cast<uint8_t *>(CPLMalloc(idxLen));
        memset(idx, 0, idxLen);
        PutBE64(idx + 0, 0);          // offset
        PutBE64(idx + 8, (uint64_t)size); // size of the tile == full blob
        VSILFILE *fp = VSIFileFromMemBuffer(idxName,
                                            reinterpret_cast<GByte *>(idx),
                                            idxLen, TRUE);
        if (!fp)
        {
            CPLFree(idx);
            VSIUnlink(datName);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // MRF XML header. Keep the std::string alive for the whole GDALOpen call.
    {
        std::string mrf = BuildMRF(rasterX, rasterY, pageX, pageY,
                                   datName, idxName);
        size_t mrfLen = mrf.size();
        uint8_t *xml = reinterpret_cast<uint8_t *>(CPLMalloc(mrfLen + 1));
        memcpy(xml, mrf.data(), mrfLen);
        xml[mrfLen] = 0;
        VSILFILE *fp = VSIFileFromMemBuffer(mrfName,
                                            reinterpret_cast<GByte *>(xml),
                                            mrfLen, TRUE);
        if (!fp)
        {
            CPLFree(xml);
            VSIUnlink(datName);
            VSIUnlink(idxName);
            return 0;
        }
        VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen(mrfName, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
                bool bOK = (nBlockYSize > 0 &&
                            nBlockXSize <= 10 * 1024 * 1024 / nBlockYSize);
                if (bOK)
                {
                    int xs = std::min(1024, GDALGetRasterXSize(hDS));
                    int ys = std::min(1024, GDALGetRasterYSize(hDS));

                    // Anchor: drive the same bytes through the known crash
                    // route (GetLockedBlockRef -> IReadBlock -> LERC_Band::
                    // Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile).
                    GDALChecksumImage(hBand, 0, 0, xs, ys);

                    // Explore: a different public entry into the same
                    // GetLockedBlockRef/IReadBlock decode path not exercised
                    // by the accepted harnesses (ComputeRasterMinMax ->
                    // GetHistogram style readers go through IRasterIO too).
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

                    // Another distinct route into IRasterIO / GetLockedBlockRef:
                    // explicit RasterIO of a single block-sized window.
                    int rw = std::min(xs, nBlockXSize > 0 ? nBlockXSize : xs);
                    int rh = std::min(ys, nBlockYSize > 0 ? nBlockYSize : ys);
                    if (rw > 0 && rh > 0)
                    {
                        size_t n = (size_t)rw * rh;
                        void *out = VSIMalloc(n);
                        if (out)
                        {
                            GDALRasterIO(hBand, GF_Read, 0, 0, rw, rh,
                                         out, rw, rh, GDT_Byte, 0, 0);
                            VSIFree(out);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(mrfName);
    VSIUnlink(datName);
    VSIUnlink(idxName);
    return 0;
}