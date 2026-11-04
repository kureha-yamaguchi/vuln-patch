#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

static const char* MRF_XML     = "/vsimem/h5_test.mrf";
static const char* MRF_DATA    = "/vsimem/h5_test.lrc";
static const char* MRF_IDX     = "/vsimem/h5_test.idx";

// Build an MRF .mrf XML describing a single-band LERC-compressed raster.
// rasterX/Y and pageX/Y come from the fuzzer so the MRF page geometry can
// disagree with the LERC header geometry embedded in the data blob (H5).
static std::string BuildMRF(int rasterX, int rasterY, int pageX, int pageY)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
          "</Raster>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
        "</MRF_META>",
        rasterX, rasterY, pageX, pageY, MRF_DATA, MRF_IDX,
        rasterX, rasterY);
    return std::string(buf);
}

// MRF index is a sequence of 16-byte records (offset, size), big-endian GIntBig.
static void WriteU64BE(unsigned char* p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (unsigned char)((v >> (8 * (7 - i))) & 0xff);
}

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Need at least the LERC2 header-sized blob to make the route meaningful.
    if (size < 8)
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------------
    // Carve H5 controlling fields: MRF page geometry that may DISAGREE with
    // the LERC header geometry embedded in the data blob. Give the fuzzer the
    // full range (no clamping to the LERC header's own dimensions).
    // ---------------------------------------------------------------------
    // Use low bytes of the blob to derive geometry so mutations steer it,
    // but keep the entire blob as the LERC data payload (byte-for-byte).
    int rasterX = (int)((data[0]) | ((data[1] & 0x3) << 8)) + 1; // 1..1024
    int rasterY = (int)((data[2]) | ((data[3] & 0x3) << 8)) + 1; // 1..1024
    int pageX   = (int)((data[4]) | ((data[5] & 0x3) << 8)) + 1; // 1..1024
    int pageY   = (int)((data[6]) | ((data[7] & 0x3) << 8)) + 1; // 1..1024

    // ---------------------------------------------------------------------
    // The LERC data file is the fuzz blob VERBATIM (same byte-to-API mapping
    // the reference harness uses when it hands (data,size) to the LERC path).
    // We copy into a library-owned buffer so VSIFileFromMemBuffer owns it.
    // ---------------------------------------------------------------------
    {
        GByte* dataCopy = static_cast<GByte*>(CPLMalloc(size));
        memcpy(dataCopy, data, size);
        VSILFILE* fpData = VSIFileFromMemBuffer(
            MRF_DATA, dataCopy, static_cast<vsi_l_offset>(size), TRUE);
        if (fpData)
            VSIFCloseL(fpData);
    }

    // ---------------------------------------------------------------------
    // Index: single tile at offset 0 with size == full blob length. This
    // drives IReadBlock to VSIMalloc(size+3), read the whole blob, and pass
    // it to LERC_Band::Decompress as src.size == size (H5: dst sized from
    // MRF pagesize, Decompress trusts pagesize == LERC header geometry).
    // ---------------------------------------------------------------------
    {
        unsigned char idxrec[16];
        WriteU64BE(idxrec + 0, 0);                             // offset
        WriteU64BE(idxrec + 8, (uint64_t)size);               // size
        GByte* idxCopy = static_cast<GByte*>(CPLMalloc(sizeof(idxrec)));
        memcpy(idxCopy, idxrec, sizeof(idxrec));
        VSILFILE* fpIdx = VSIFileFromMemBuffer(
            MRF_IDX, idxCopy, sizeof(idxrec), TRUE);
        if (fpIdx)
            VSIFCloseL(fpIdx);
    }

    // ---------------------------------------------------------------------
    // The .mrf XML. Keep the std::string alive until after the memfile has
    // been created with its own copy (VSIFileFromMemBuffer copies when the
    // buffer is library-owned and we pass TRUE for bTakeOwnership).
    // ---------------------------------------------------------------------
    {
        std::string mrf = BuildMRF(rasterX, rasterY, pageX, pageY);
        size_t xmlLen = mrf.size();
        GByte* xmlCopy = static_cast<GByte*>(CPLMalloc(xmlLen + 1));
        memcpy(xmlCopy, mrf.c_str(), xmlLen + 1);
        VSILFILE* fpXml = VSIFileFromMemBuffer(
            MRF_XML, xmlCopy, static_cast<vsi_l_offset>(xmlLen), TRUE);
        if (fpXml)
            VSIFCloseL(fpXml);
        // mrf (the std::string) may now safely go out of scope: the memfile
        // owns xmlCopy.
    }

    // ---------------------------------------------------------------------
    // Drive the MRF route: open the .mrf, then force block decompression via
    // GDALChecksumImage -> RasterIO -> GetLockedBlockRef -> IReadBlock ->
    // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
    // ---------------------------------------------------------------------
    GDALDatasetH hDS = GDALOpenEx(MRF_XML, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int nXS = GDALGetRasterXSize(hDS);
                int nYS = GDALGetRasterYSize(hDS);
                if (nXS > 0 && nYS > 0)
                {
                    int cx = nXS < 1024 ? nXS : 1024;
                    int cy = nYS < 1024 ? nYS : 1024;
                    // Checksum reads whole blocks -> IReadBlock -> Decompress.
                    GDALChecksumImage(hBand, 0, 0, cx, cy);

                    // Alternate route not used by the reference harness:
                    // ComputeRasterMinMax also pulls blocks through
                    // GetLockedBlockRef -> IReadBlock -> Decompress.
                    double adfMinMax[2];
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // Clean up the vsimem files so each input starts fresh.
    VSIUnlink(MRF_XML);
    VSIUnlink(MRF_DATA);
    VSIUnlink(MRF_IDX);

    return 0;
}