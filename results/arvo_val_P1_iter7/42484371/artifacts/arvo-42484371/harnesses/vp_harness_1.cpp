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
    if (!inited) {
        inited = true;
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
    }
}

// Build a minimal MRF dataset in /vsimem whose single data tile is the
// fuzz-provided LERC2 blob. The MRF geometry is chosen so LERC_Band::Decompress
// passes its img.pagesize / dt / dst.size checks against the embedded header,
// taking the Lerc2 (not Huffman) path into ReadTiles -> ReadTile.
//
// LERC2 header geometry fields are carved from the fuzz bytes so that
// nCols/nRows/microBlockSize vary (steering tile count & tile geometry),
// while the MRF .mrf must agree with nCols/nRows for Decompress to proceed.
// We therefore read the embedded header geometry from the fuzz bytes and
// mirror it into the MRF XML.

static uint32_t rd_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Need enough for a LERC2 header to be plausible.
    if (size < 40 || size > (1u << 20))
        return 0;

    // The LERC2 header layout (version 2+) after the "Lerc2 " magic is:
    //   int version, int checksum?(varies), int nRows, int nCols,
    //   int numValidPixel, int microBlockSize, int blobSize, int dt, ...
    // We don't re-implement parsing; instead we extract candidate nCols/nRows
    // from a fixed offset region of the fuzz bytes to mirror into the MRF XML,
    // and rely on the library's own ReadHeader to validate.
    //
    // The PoC begins "Lerc2 Cnt" (0x4c 0x65 0x72 0x63 0x32 0x20 ...). Offsets
    // 10.. hold little-endian ints in the recorded PoC. We read two of them as
    // the geometry hint, clamped to a small sane range so the MRF stays cheap
    // to allocate, but still fuzzer-controlled.

    uint32_t hintA = rd_u32_le(data + 10);
    uint32_t hintB = rd_u32_le(data + 14);

    // Keep page geometry small & positive so block allocation is cheap, but
    // let the fuzzer pick within the range. These only size the MRF container;
    // the embedded LERC2 header still drives ReadTile loops.
    int nCols = (int)(hintA % 64) + 1;
    int nRows = (int)(hintB % 64) + 1;

    // Data type for the MRF band. Byte matches the PoC's Byte decode path and
    // keeps GetL2DataType(hdInfo.dt)==img.dt consistent with the common seed.
    // (The LERC2 header's own dt must agree; the fuzzer mutates it, mismatches
    // are rejected cleanly by Decompress.)
    const char *mrfDataType = "Byte";

    const char *dataFileName = "/vsimem/mrf_h2_tile.lrc";
    const char *idxFileName  = "/vsimem/mrf_h2.idx";
    const char *mrfFileName  = "/vsimem/mrf_h2.mrf";

    // 1) Write the data file: the raw fuzz bytes ARE the LERC2 tile blob.
    //    Same bytes-to-API mapping as the reference harness: no re-encoding.
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            dataFileName,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
            size, FALSE);
        if (!fp) return 0;
        VSIFCloseL(fp);
    }

    // 2) Write the index file: one tile entry -> offset 0, size = blob size.
    //    MRF .idx entries are two big-endian 64-bit values: offset then size.
    {
        unsigned char idx[16];
        GUIntBig offset = 0;
        GUIntBig tsize  = (GUIntBig)size;
        for (int i = 0; i < 8; i++)
            idx[i] = (unsigned char)((offset >> (8 * (7 - i))) & 0xff);
        for (int i = 0; i < 8; i++)
            idx[8 + i] = (unsigned char)((tsize >> (8 * (7 - i))) & 0xff);

        VSILFILE *fp = VSIFOpenL(idxFileName, "wb");
        if (!fp) { VSIUnlink(dataFileName); return 0; }
        VSIFWriteL(idx, 1, sizeof(idx), fp);
        VSIFCloseL(fp);
    }

    // 3) Write the .mrf XML. pagesize == raster size so there's exactly one
    //    tile/block, matching the single index entry. COMPRESS=LERC selects
    //    the LERC_Band path -> Decompress -> Lerc2::Decode -> ReadTiles.
    {
        char *xml = CPLSPrintf(
            "<MRF_META>"
            "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>%s</DataType>"
            "<DataValues>"
            "</DataValues>"
            "<Quality>50</Quality>"
            "</Raster>"
            "<Rsets model=\"uniform\"/>"
            "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
            "</GeoTags>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
            "</MRF_META>",
            nCols, nRows, nCols, nRows, mrfDataType,
            nCols, nRows, dataFileName, idxFileName);

        VSILFILE *fp = VSIFOpenL(mrfFileName, "wb");
        if (!fp) {
            VSIUnlink(dataFileName);
            VSIUnlink(idxFileName);
            return 0;
        }
        VSIFWriteL(xml, 1, strlen(xml), fp);
        VSIFCloseL(fp);
    }

    // 4) Open and drive decode through the real public API. GDALChecksumImage
    //    reads whole blocks -> IRasterIO -> GetLockedBlockRef -> IReadBlock
    //    -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(mrfFileName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);
    if (hDS) {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand) continue;

            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            if (bx <= 0 || by <= 0) continue;
            // Keep work bounded.
            if ((GIntBig)bx * by > 10 * 1024 * 1024) continue;

            // Primary route: checksum (reads every block, triggers decode).
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));

            // Diverge from the reference harness: re-drive the SAME decoded
            // state through a different public reader that also funnels into
            // IRasterIO -> GetLockedBlockRef -> IReadBlock, exercising the
            // bit-stuffed tile branch via an alternate caller path.
            double adfMinMax[2];
            GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(mrfFileName);
    VSIUnlink(idxFileName);
    VSIUnlink(dataFileName);

    return 0;
}