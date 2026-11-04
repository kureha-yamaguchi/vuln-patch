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

// H1 route: Build an MRF dataset whose LERC band has a non-Byte data type
// (Int32 / Float32 / Float64) so that Lerc2::Decode<T> instantiates a
// non-Byte ReadTile. Then drive the fuzz bytes through a NEW public entry
// (GDALGetRandomRasterSample / GDALGetRasterHistogram), which also route
// through GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
// Lerc2::Decode -> ReadTiles -> ReadTile, exercising the comprFlag==0
// uncompressed-wide-type overread that the Byte-only PoC never touches.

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

// Pick a GDAL data type name for an MRF .mrf and the matching LERC dt.
// We let the fuzzer control which of the non-Byte types is used.
static const char* PickType(uint8_t sel)
{
    switch (sel % 4)
    {
        case 0: return "Int32";
        case 1: return "Float32";
        case 2: return "Float64";
        default: return "UInt32";
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 4)
        return 0;

    // Carve a few control bytes; the fuzzer owns these entirely.
    const uint8_t selType = data[0];
    // nCols / nRows from fuzz bytes (small, bounded so decode buffers are tiny
    // and per-input work stays fast, but still > 0). These feed the MRF page
    // geometry AND, when they mismatch the embedded LERC header, exercise the
    // geometry-trust assumption.
    int nCols = 1 + (data[1] & 0x0F);   // 1..16
    int nRows = 1 + (data[2] & 0x0F);   // 1..16

    const char* pszType = PickType(selType);

    // The remaining bytes become the LERC2 tile payload inside the data file.
    // We do NOT re-encode them: they are spliced directly after a Lerc2 header
    // so the fuzzer starts inside the LERC2 dialect. The PoC's "Lerc2 Cnt..."
    // prefix will survive mutation and be parsed by GetHeaderInfo.
    const uint8_t* payload = data + 3;
    size_t payloadLen = size - 3;

    // Build the MRF .mrf XML describing a single-tile, single-band raster of
    // the chosen (non-Byte) data type, with LERC compression. Page size equals
    // the full raster so a single IReadBlock decodes the whole LERC blob.
    char szXML[1024];
    snprintf(szXML, sizeof(szXML),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>%s</DataType>"
          "</Raster>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
          "<Rsets model=\"uniform\"/>"
          "<DataValues NoData=\"\"/>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, pszType, nCols, nRows);

    const char* pszMRF = "/vsimem/h1.mrf";
    const char* pszDat = "/vsimem/h1.lrc";   // default MRF data extension family
    const char* pszIdx = "/vsimem/h1.idx";

    // Write the .mrf header.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszMRF,
            reinterpret_cast<GByte*>(const_cast<char*>(szXML)),
            static_cast<int>(strlen(szXML)),
            FALSE);
        if (!fp) return 0;
        VSIFCloseL(fp);
    }

    // The MRF data file: the fuzzed LERC2 blob (payload) placed at offset 0.
    // MRF default data file naming uses the base name; to be robust across
    // MRF versions we create both the common data extension and a .lrc.
    // The LERC blob begins with a Lerc2 header ("Lerc2 ..." magic) that
    // GetHeaderInfo parses; the fuzzer owns all header fields including dt,
    // nRows, nCols, comprFlag, so it can drive ReadTile's comprFlag==0 branch.
    GByte* datBuf = static_cast<GByte*>(VSIMalloc(payloadLen ? payloadLen : 1));
    if (!datBuf)
    {
        VSIUnlink(pszMRF);
        return 0;
    }
    if (payloadLen)
        memcpy(datBuf, payload, payloadLen);

    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszDat, datBuf,
            static_cast<int>(payloadLen ? payloadLen : 1),
            TRUE /* take ownership */);
        if (!fp)
        {
            VSIFree(datBuf);
            VSIUnlink(pszMRF);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // Build a minimal MRF index: one entry pointing offset 0, size payloadLen.
    // Index entries are two big-endian 64-bit values: offset then size.
    {
        unsigned char idx[16];
        unsigned long long off = 0;
        unsigned long long sz = static_cast<unsigned long long>(payloadLen);
        for (int i = 0; i < 8; i++) idx[i]       = (off >> (56 - 8*i)) & 0xFF;
        for (int i = 0; i < 8; i++) idx[8 + i]   = (sz  >> (56 - 8*i)) & 0xFF;
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszIdx, reinterpret_cast<GByte*>(idx), sizeof(idx), FALSE);
        if (fp) VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen(pszMRF, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands >= 1)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                // NEW ROUTE 1: GDALGetRandomRasterSample.
                // This calls GetLockedBlockRef -> IReadBlock -> Decompress ->
                // Decode<T> -> ReadTiles -> ReadTile for a non-Byte T, a path
                // no accepted harness takes. It is driven by the same fuzz
                // bytes before we touch the known-crash checksum route.
                int nSamples = 16;
                float* pafSamples =
                    static_cast<float*>(VSIMalloc(sizeof(float) * nSamples));
                if (pafSamples)
                {
                    GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                    VSIFree(pafSamples);
                }

                // NEW ROUTE 2: GDALGetRasterHistogram also reads whole blocks
                // through GetLockedBlockRef/IReadBlock, re-entering the LERC2
                // decode path for the non-Byte band.
                {
                    int nBuckets = 16;
                    GUIntBig* panHist =
                        static_cast<GUIntBig*>(
                            VSIMalloc(sizeof(GUIntBig) * nBuckets));
                    if (panHist)
                    {
                        GDALGetRasterHistogramEx(
                            hBand,
                            0.0, 256.0,
                            nBuckets, panHist,
                            FALSE /* include out of range */,
                            FALSE /* approx */,
                            GDALDummyProgress, nullptr);
                        VSIFree(panHist);
                    }
                }

                // Anchor last: the checksum path reproduces the known entry,
                // but on the FIXED build the earlier new routes have already
                // exercised ReadTile<T> for wide types.
                GDALChecksumImage(hBand, 0, 0, nCols, nRows);
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(pszMRF);
    VSIUnlink(pszDat);
    VSIUnlink(pszIdx);

    return 0;
}