#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Route H6: LERC v1 (CntZImage) container reached via DecompressLERC when
// Lerc2::GetHeaderInfo fails (magic is NOT the Lerc2 file key). We build a real
// MRF dataset in memory whose single tile is a LERC-v1 blob carved from the
// fuzz bytes, then drive it through a NEW public entry point (GDALGetRasterHistogram
// / GetHistogram) rather than the already-covered GDALChecksumImage path.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        // MRF is normally in GDAL_SKIP list of some builds; make sure it is
        // not skipped and register everything.
        CPLSetConfigOption("GDAL_SKIP", "");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        done = true;
    }
}

// Write a little-endian uint32 into a growing byte buffer.
static void put_u32(std::string_view) {}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 8)
        return 0;

    // --- Carve controlling fields from the fuzz input ---
    // First 4 bytes: tiny raster geometry selector for the MRF page.
    // Keep raster small so per-input work stays cheap.
    const int xdim = 1 + (data[0] % 8);   // 1..8
    const int ydim = 1 + (data[1] % 8);   // 1..8

    // The rest of the input is the LERC-v1 page payload. The LERC-v1 header
    // (CntZImage) magic "CntZImage " is what makes Lerc2::GetHeaderInfo fail
    // and Decompress fall through to DecompressLERC -> CntZImage::read.
    // We must splice the magic in front of the fuzz-owned tile/count bytes so
    // the fuzzer starts inside the LERC-v1 dialect.
    const uint8_t *payload = data + 2;
    const size_t payload_len = size - 2;

    // Build the LERC-v1 page blob: "CntZImage " + fuzzer-controlled rest.
    // The CntZImage reader validates the magic then reads version, type, height,
    // width, maxZError (doubles/ints) and then tile data; we let the fuzzer own
    // everything after the magic so tile counts and bit-stuffer bytes vary.
    static const char kMagic[] = "CntZImage ";       // 10 chars incl trailing space
    const size_t kMagicLen = sizeof(kMagic) - 1;

    std::string blob;
    blob.reserve(kMagicLen + payload_len);
    blob.append(kMagic, kMagicLen);
    blob.append(reinterpret_cast<const char *>(payload), payload_len);

    // --- Build the MRF data file (.lrc) : a single tile = the LERC-v1 blob ---
    const char *dataFile = "/vsimem/h6_data.lrc";
    const char *idxFile  = "/vsimem/h6_data.idx";
    const char *mrfFile  = "/vsimem/h6_test.mrf";

    const GUInt32 tileSize = static_cast<GUInt32>(blob.size());

    {
        VSILFILE *fp = VSIFOpenL(dataFile, "wb");
        if (!fp)
            return 0;
        VSIFWriteL(blob.data(), 1, blob.size(), fp);
        VSIFCloseL(fp);
    }

    // --- Build the MRF index file (.idx) : 16-byte record, big-endian ---
    // ILIdx = { GIntBig offset; GIntBig size; } stored big-endian.
    {
        unsigned char idx[16];
        GUIntBig off = 0;
        GUIntBig sz  = tileSize;
        for (int i = 0; i < 8; i++)
            idx[i] = static_cast<unsigned char>((off >> (8 * (7 - i))) & 0xff);
        for (int i = 0; i < 8; i++)
            idx[8 + i] = static_cast<unsigned char>((sz >> (8 * (7 - i))) & 0xff);
        VSILFILE *fp = VSIFOpenL(idxFile, "wb");
        if (!fp)
        {
            VSIUnlink(dataFile);
            return 0;
        }
        VSIFWriteL(idx, 1, sizeof(idx), fp);
        VSIFCloseL(fp);
    }

    // --- Build the MRF descriptor (.mrf XML) ---
    // A single Byte band, single page of xdim x ydim, LERC compression.
    char xml[2048];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
          "</Raster>"
          "<GeoTags><BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/></GeoTags>"
        "</MRF_META>",
        xdim, ydim, xdim, ydim, dataFile, idxFile, xdim, ydim);

    {
        VSILFILE *fp = VSIFOpenL(mrfFile, "wb");
        if (!fp)
        {
            VSIUnlink(dataFile);
            VSIUnlink(idxFile);
            return 0;
        }
        VSIFWriteL(xml, 1, strlen(xml), fp);
        VSIFCloseL(fp);
    }

    // --- Open and drive deep into the decoder via a NEW public entry point ---
    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(mrfFile, GA_ReadOnly);
    }
    catch (...)
    {
        VSIUnlink(mrfFile);
        VSIUnlink(idxFile);
        VSIUnlink(dataFile);
        return 0;
    }

    if (hDS)
    {
        try
        {
            const int nBands = GDALGetRasterCount(hDS);
            if (nBands >= 1)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand)
                {
                    // NEW ROUTE: GetHistogram -> GetLockedBlockRef -> IReadBlock
                    // -> LERC_Band::Decompress -> DecompressLERC -> CntZImage::read
                    // This is a public entry point NOT used by the covered harnesses'
                    // GDALChecksumImage route, so it opens a distinct outer caller
                    // into the same unfixed tile-decode region.
                    const int nBuckets = 256;
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));

                    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, nBuckets,
                                             anHist,
                                             /*bIncludeOutOfRange=*/FALSE,
                                             /*bApproxOK=*/FALSE,
                                             GDALDummyProgress, nullptr);

                    // Second, distinct deep route through the same block machinery:
                    // ComputeRasterMinMax also calls GetLockedBlockRef->IReadBlock.
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, /*bApproxOK=*/FALSE, adfMinMax);
                }
            }
        }
        catch (...)
        {
            GDALClose(hDS);
            VSIUnlink(mrfFile);
            VSIUnlink(idxFile);
            VSIUnlink(dataFile);
            return 0;
        }

        GDALClose(hDS);
    }

    VSIUnlink(mrfFile);
    VSIUnlink(idxFile);
    VSIUnlink(dataFile);
    return 0;
}