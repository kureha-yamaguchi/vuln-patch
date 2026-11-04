#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>
#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Build an in-memory MRF (.mrf header + .lrc data file) whose single tile is a
// LERC2 blob of exactly header length with hostile geometry carved from the
// fuzz bytes. Then drive decode into Lerc2::ReadHeader via public entry points
// (GetHistogram / GetRandomRasterSample / Fill) NOT used by the accepted set.

static void ensure_init()
{
    static bool done = false;
    if (!done) {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        CPLPushErrorHandler(CPLQuietErrorHandler);
        done = true;
    }
}

// Little-endian stores
static void put_i32(uint8_t* p, int32_t v) { memcpy(p, &v, 4); }
static void put_dbl(uint8_t* p, double v)   { memcpy(p, &v, 8); }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // We own a block of fuzz bytes to carve the LERC2 header geometry from.
    // Need: 7 ints (version + 6 geometry) worth of control + 3 doubles.
    // Lay out: [fixed magic "Lerc2 "][version:int][6 ints][3 doubles]
    // The LERC2 fileKey is "Lerc2 " (6 bytes). ReadHeader reads:
    //   fileKey(6) + version(4) + 6*int(24) + 3*double(24) = 58 bytes header.
    const size_t kFileKeyLen = 6;      // "Lerc2 "
    const size_t kHeaderLen  = kFileKeyLen + 4 + 24 + 24; // 58

    if (size < 48)
        return 0;

    // Carve controlling fields directly from the fuzz input (give full range).
    // Use a rolling cursor over data for the geometry fields.
    size_t c = 0;
    auto take4 = [&](int32_t def) -> int32_t {
        if (c + 4 <= size) { int32_t v; memcpy(&v, data + c, 4); c += 4; return v; }
        return def;
    };
    auto take8 = [&](double def) -> double {
        if (c + 8 <= size) { double v; memcpy(&v, data + c, 8); c += 8; return v; }
        return def;
    };

    int32_t version        = take4(2);
    int32_t nRows          = take4(1);
    int32_t nCols          = take4(1);
    int32_t numValidPixel  = take4(1);
    int32_t microBlockSize = take4(8);
    int32_t blobSize       = take4((int32_t)kHeaderLen);
    int32_t dt             = take4(0);          // 0 == DT_Char/Byte family
    double  maxZError      = take8(0.0);
    double  zMin           = take8(0.0);
    double  zMax           = take8(1.0);

    // Clamp version so ReadHeader does not early-reject with "reader outdated".
    // m_currentVersion is small; keep version in [0,3] so we actually reach the
    // geometry copy and downstream trust. (We still leave geometry unbounded.)
    if (version < 0) version = 0;
    version &= 0x3;

    // Assemble the LERC2 blob of exactly header length.
    uint8_t lerc[64];
    memset(lerc, 0, sizeof(lerc));
    memcpy(lerc, "Lerc2 ", kFileKeyLen);
    size_t off = kFileKeyLen;
    put_i32(lerc + off, version);        off += 4;
    put_i32(lerc + off, nRows);          off += 4;
    put_i32(lerc + off, nCols);          off += 4;
    put_i32(lerc + off, numValidPixel);  off += 4;
    put_i32(lerc + off, microBlockSize); off += 4;
    put_i32(lerc + off, blobSize);       off += 4;
    put_i32(lerc + off, dt);             off += 4;
    put_dbl(lerc + off, maxZError);      off += 8;
    put_dbl(lerc + off, zMin);           off += 8;
    put_dbl(lerc + off, zMax);           off += 8;
    const size_t lercLen = off; // == kHeaderLen

    // The MRF container describes geometry. For Decompress to accept and reach
    // the decode (and thus ReadHeader on the embedded blob), MRF page geometry
    // must match the LERC header's nCols/nRows. But here we deliberately make
    // the MRF page geometry a SMALL, fixed value and let the embedded LERC
    // header carry the hostile geometry. The header-parse (ReadHeader) runs
    // BEFORE the geometry cross-check in Decompress, so even if Decompress
    // later rejects, ReadHeader has already consumed fixed-length reads off a
    // possibly-short blob (this blob is exactly header-length -> the degenerate
    // path under test).
    //
    // We still give the fuzzer the freedom to make MRF match the header by
    // reusing the carved nRows/nCols when they are small/positive.
    int mrfX = 1, mrfY = 1;
    if (nCols > 0 && nCols <= 64 && nRows > 0 && nRows <= 64) {
        mrfX = nCols;
        mrfY = nRows;
    }

    // Build the .mrf XML describing a single-tile LERC raster.
    // Data type GByte (matches dt==0 family in LERC terms for the Byte path).
    char xml[2048];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
          "</Raster>"
          "<Rsets model=\"uniform\" />"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
          "</GeoTags>"
          "<DataFile>/vsimem/h4_lerc.lrc</DataFile>"
          "<IndexFile>/vsimem/h4_lerc.idx</IndexFile>"
        "</MRF_META>",
        mrfX, mrfY, mrfX, mrfY, mrfX, mrfY);

    const char* mrfName = "/vsimem/h4_lerc.mrf";
    const char* datName = "/vsimem/h4_lerc.lrc";
    const char* idxName = "/vsimem/h4_lerc.idx";

    // Write the .mrf (XML).
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            mrfName,
            reinterpret_cast<GByte*>(const_cast<char*>(xml)),
            (vsi_l_offset)strlen(xml), FALSE);
        if (fp) VSIFCloseL(fp);
    }

    // Write the .lrc (data file): our LERC2 blob at offset 0.
    {
        VSILFILE* fp = VSIFOpenL(datName, "wb");
        if (fp) {
            VSIFWriteL(lerc, 1, lercLen, fp);
            VSIFCloseL(fp);
        }
    }

    // Write the .idx (tile index): MRF index entries are 16 bytes each:
    //   offset (GUIntBig, big-endian), size (GUIntBig, big-endian).
    // One tile => one entry pointing at offset 0, size = lercLen.
    {
        uint8_t idx[16];
        memset(idx, 0, sizeof(idx));
        // big-endian offset = 0 (already zero)
        // big-endian size = lercLen
        uint64_t sz = (uint64_t)lercLen;
        for (int i = 0; i < 8; i++)
            idx[15 - i] = (uint8_t)((sz >> (8 * i)) & 0xff);
        VSILFILE* fp = VSIFOpenL(idxName, "wb");
        if (fp) {
            VSIFWriteL(idx, 1, sizeof(idx), fp);
            VSIFCloseL(fp);
        }
    }

    // Open via GDAL and drive decode through NEW entry points.
    GDALDatasetH hDS = GDALOpen(mrfName, GA_ReadOnly);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                // Guard against absurd raster sizes creating huge work.
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 0 && ys > 0 && xs <= 4096 && ys <= 4096) {

                    // ROUTE 1 (not used by accepted set): GDALGetHistogram.
                    // GetHistogram -> GetLockedBlockRef -> IReadBlock ->
                    // LERC_Band::Decompress -> Lerc2::Decode -> ReadHeader.
                    {
                        GUIntBig panHist[16];
                        memset(panHist, 0, sizeof(panHist));
                        GDALGetHistogramEx(hBand, -0.5, 255.5, 16, panHist,
                                           /*bIncludeOutOfRange=*/FALSE,
                                           /*bApproxOK=*/FALSE,
                                           NULL, NULL);
                    }

                    // ROUTE 2 (not used by accepted set): random sampling.
                    // GDALGetRandomRasterSample -> GetLockedBlockRef -> ...
                    {
                        const int nSamples = 16;
                        float* pafSamples = static_cast<float*>(
                            VSIMalloc(sizeof(float) * nSamples));
                        if (pafSamples) {
                            memset(pafSamples, 0, sizeof(float) * nSamples);
                            GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                            VSIFree(pafSamples);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    // Clean up the vsimem files we own (GDAL no longer references them).
    VSIUnlink(mrfName);
    VSIUnlink(datName);
    VSIUnlink(idxName);

    return 0;
}