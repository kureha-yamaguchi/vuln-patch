#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// This harness pursues sibling-bug hypothesis H4: Lerc2::ReadDataOneSweep.
//
// Route rationale:
//   The reference harness reaches ReadTile via GDALChecksumImage -> GDALRasterIO.
//   This harness instead builds an MRF/LERC2 container in-memory and drives the
//   decode through a DIFFERENT public entry point: GDALReadBlock() (direct block
//   fetch), which no accepted harness calls. GDALReadBlock -> GDALMRFRasterBand
//   ::IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode. By arranging the
//   LERC2 blob so zMin != zMax and numValidPixel > 0, Decode reads the
//   readDataOneSweep flag byte and, when non-zero, dispatches to
//   Lerc2::ReadDataOneSweep -- the H4 site -- rather than ReadTiles.
//
// The fuzzer owns the LERC2 payload bytes (header fields, the one-sweep flag,
// and the pixel payload) so it can violate the "encoded data stays in blob"
// assumption that ReadDataOneSweep shares with ReadTile.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        done = true;
    }
}

// Build a minimal MRF .mrf XML header pointing at an in-memory data file that
// holds a single LERC2 tile. The LERC2 blob itself is carved from the fuzz
// input so mutations drive the header/flag/payload fields.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 4)
        return 0;

    // Carve a few control bytes to pick the tile geometry so the fuzzer can
    // vary numTilesVert/Hori and tile extents feeding the bounds assumptions.
    // Keep the raster tiny so per-input work stays small.
    int nCols = 1 + (data[0] & 0x07);   // 1..8
    int nRows = 1 + (data[1] & 0x07);   // 1..8

    // The remaining bytes form the LERC2 blob payload directly. We do NOT
    // re-encode them: the fuzzer owns the header fields, the one-sweep flag,
    // and the pixel data that ReadDataOneSweep / ReadTile consume.
    const uint8_t *blob = data + 2;
    size_t blobLen = size - 2;
    if (blobLen == 0)
        return 0;

    // Unique vsimem names per input to avoid any lingering state between runs.
    static unsigned long counter = 0;
    char szData[64];
    char szMrf[64];
    snprintf(szData, sizeof(szData), "/vsimem/h4_%lu.lrc", counter);
    snprintf(szMrf,  sizeof(szMrf),  "/vsimem/h4_%lu.mrf", counter);
    counter++;

    // Write the LERC2 blob as the MRF data file.
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            szData,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(blob)),
            static_cast<vsi_l_offset>(blobLen),
            FALSE /* do not take ownership */);
        if (!fp)
            return 0;
        VSIFCloseL(fp);
    }

    // Compose an MRF header describing a single-tile Byte raster compressed
    // with LERC. The data file holds our fuzzed LERC2 blob. We point the index
    // implicitly (single tile, offset 0, size = blob length) by using an
    // explicit <DataValues>/no-index single-tile layout via the data file size.
    //
    // MRF requires an index; for a single tile MRF can derive it. We provide a
    // cache-less MRF referencing the raw data file. The tile size we claim here
    // becomes tinfo.size in IReadBlock, which sizes the allocated buffer that
    // the LERC2 decoder may over-read (the overflowed buffer in the crash).
    char szXML[1024];
    snprintf(szXML, sizeof(szXML),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
            "<DataFile>%s</DataFile>"
          "</Raster>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
          "</GeoTags>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, szData, nCols, nRows);

    {
        size_t xmlLen = strlen(szXML);
        GByte *xmlCopy = reinterpret_cast<GByte *>(VSIMalloc(xmlLen));
        if (!xmlCopy)
        {
            VSIUnlink(szData);
            return 0;
        }
        memcpy(xmlCopy, szXML, xmlLen);
        VSILFILE *fp = VSIFileFromMemBuffer(
            szMrf, xmlCopy, static_cast<vsi_l_offset>(xmlLen),
            TRUE /* take ownership of xmlCopy */);
        if (!fp)
        {
            VSIFree(xmlCopy);
            VSIUnlink(szData);
            return 0;
        }
        VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen(szMrf, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands >= 1)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
                if (nBXSize > 0 && nBYSize > 0 &&
                    nBXSize <= 64 && nBYSize <= 64)
                {
                    size_t cellSz =
                        GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand));
                    size_t blockBytes =
                        static_cast<size_t>(nBXSize) * nBYSize * cellSz;

                    void *buf1 = VSIMalloc(blockBytes ? blockBytes : 1);
                    void *buf2 = VSIMalloc(blockBytes ? blockBytes : 1);
                    if (buf1 && buf2)
                    {
                        // NEW ROUTE: GDALReadBlock -> IReadBlock -> Decompress
                        // -> Lerc2::Decode -> (readDataOneSweep ?
                        //    ReadDataOneSweep : ReadTiles). This reaches the
                        // H4 site without going through GDALChecksumImage.
                        memset(buf1, 0xAA, blockBytes);
                        CPLErr e1 =
                            GDALReadBlock(hBand, 0, 0, buf1);

                        // Metamorphic / oracle check: reading the same block
                        // twice must yield identical bytes for any correct
                        // implementation (block cache or fresh decode). A
                        // disagreement here would indicate the decoder read
                        // uninitialised / out-of-bounds data that varies
                        // between calls -- a non-crashing symptom of the same
                        // unbounded-advance root cause.
                        memset(buf2, 0x55, blockBytes);
                        CPLErr e2 =
                            GDALReadBlock(hBand, 0, 0, buf2);

                        if (e1 == CE_None && e2 == CE_None && blockBytes > 0)
                        {
                            if (memcmp(buf1, buf2, blockBytes) != 0)
                            {
                                fprintf(stderr,
                                    "[oracle:readblock-nondeterminism] "
                                    "two GDALReadBlock calls on the same "
                                    "block returned different bytes\n");
                                std::abort();
                            }
                        }
                    }
                    VSIFree(buf1);
                    VSIFree(buf2);
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(szMrf);
    VSIUnlink(szData);
    return 0;
}