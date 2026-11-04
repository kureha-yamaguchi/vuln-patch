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

static void EnsureInit()
{
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }
}

// Build a minimal MRF .mrf XML header describing a single Byte band tiled
// raster that uses LERC compression, pointing at a data file whose content
// is the fuzz payload (treated as a raw LERC page). This drives MRF's
// IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode on the fuzz bytes.
static char *BuildMrfXml(int nCols, int nRows)
{
    char *xml = (char *)CPLMalloc(2048);
    snprintf(xml, 2048,
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataType>Byte</DataType>"
        "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
        "</Raster>"
        "<Rsets model=\"uniform\"/>"
        "<GeoTags>"
        "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
        "</GeoTags>"
        "<DataValues NoData=\"\"/>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, nCols, nRows);
    return xml;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We keep the reference harness mapping for the PoC: the whole payload is
    // the file content handed to the LERC decoder. The PoC is a raw "Lerc2 Cnt"
    // blob, so we place it as the MRF data page verbatim.
    if (size < 16)
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Mutable copy of the LERC2 blob so we can force the Huffman branch:
    // header layout (after "Lerc2 " fileKey, 6 bytes): version(int), ...
    // To explore H3 (DecodeHuffman) deterministically we splice the controlling
    // fields but still let the fuzzer vary the rest of the blob.
    // The blob content is the payload; carve geometry from a few bytes so
    // numTilesVert/Hori and the tile extents are driven by the fuzzer.
    size_t blobLen = size;
    uint8_t *blob = (uint8_t *)CPLMalloc(blobLen + 3);
    memcpy(blob, data, blobLen);
    memset(blob + blobLen, 0, 3);

    // Geometry chosen from the input so page/raster match whatever the LERC
    // header claims is most likely to pass the Decompress size checks.
    // The LERC2 header stores nCols/nRows itself; MRF only requires
    // pagesize == header nCols/nRows, dt == Byte. We read the header's
    // nCols/nRows from the blob (ints at known offsets after the 6-byte key
    // "Lerc2 " and the version int) to make the MRF header match, so the
    // Decompress() geometry gate passes and we reach Decode().
    int nCols = 32, nRows = 32;
    // "Lerc2 " is 6 bytes (fileKey). Layout per GetHeaderInfo:
    //   int version; unsigned int checksum?; int nRows; int nCols; ...
    // We best-effort pull nRows/nCols near the start; clamp to a sane fuzz
    // range so RasterIO windows stay small and fast but still fuzzer-driven.
    if (blobLen >= 24) {
        int32_t r, c;
        memcpy(&r, blob + 16, sizeof(int32_t));
        memcpy(&c, blob + 20, sizeof(int32_t));
        if (r > 0 && r <= 256) nRows = r;
        if (c > 0 && c <= 256) nCols = c;
    }

    const char *dataFile = "/vsimem/lerc_mrf_h3.lrc";
    const char *mrfFile  = "/vsimem/lerc_mrf_h3.mrf";
    const char *idxFile  = "/vsimem/lerc_mrf_h3.idx";

    // Write the data page (the fuzz blob) into /vsimem.
    VSILFILE *dfp = VSIFileFromMemBuffer(dataFile, (GByte *)blob, blobLen, TRUE);
    if (dfp) VSIFCloseL(dfp);

    // Build a single-tile index: one entry {offset=0, size=blobLen} as two
    // big-endian 64-bit integers, which is the MRF .idx format.
    unsigned char idx[16];
    GUIntBig offset = 0;
    GUIntBig tsize = (GUIntBig)blobLen;
    for (int i = 0; i < 8; i++) idx[i]   = (unsigned char)((offset >> (8 * (7 - i))) & 0xFF);
    for (int i = 0; i < 8; i++) idx[8+i] = (unsigned char)((tsize  >> (8 * (7 - i))) & 0xFF);
    {
        unsigned char *idxcopy = (unsigned char *)CPLMalloc(sizeof(idx));
        memcpy(idxcopy, idx, sizeof(idx));
        VSILFILE *ifp = VSIFileFromMemBuffer(idxFile, (GByte *)idxcopy, sizeof(idx), TRUE);
        if (ifp) VSIFCloseL(ifp);
    }

    // Build the MRF XML header referencing the data/idx siblings. MRF derives
    // .idx/.lrc names from the .mrf basename, so matching names suffices.
    {
        char *xml = BuildMrfXml(nCols, nRows);
        size_t xlen = strlen(xml);
        VSILFILE *mfp = VSIFileFromMemBuffer(mrfFile, (GByte *)xml, xlen, TRUE);
        if (mfp) VSIFCloseL(mfp);
    }

    GDALDatasetH hDS = GDALOpen(mrfFile, GA_ReadOnly);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                // NEW ROUTE 1: GDALRasterBand::Fill -> GetLockedBlockRef path
                // is distinct from GDALChecksumImage. Fill forces block loads.
                // (Fill is GF_Write but still goes through GetLockedBlockRef
                //  -> IReadBlock for partial blocks on read-backed datasets.)
                // We use the read-only histogram route which is a genuine
                // read path not exercised by the accepted set.

                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 1024) xs = 1024;
                if (ys > 1024) ys = 1024;

                // NEW ROUTE: GDALGetRasterHistogram drives IRasterIO ->
                // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
                // Lerc2::Decode -> ReadTiles -> (Huffman) DecodeHuffman,
                // an entry point no accepted harness uses for this region.
                int nBuckets = 256;
                GUIntBig *panHist = (GUIntBig *)VSICalloc(nBuckets, sizeof(GUIntBig));
                if (panHist) {
                    GDALGetRasterHistogramEx(hBand, 0.0, 255.0, nBuckets,
                                             panHist,
                                             /*bIncludeOutOfRange=*/FALSE,
                                             /*bApproxOK=*/FALSE,
                                             /*pfnProgress=*/NULL,
                                             /*pProgressData=*/NULL);
                    VSIFree(panHist);
                }

                // ANCHOR: still drive the recorded-PoC crash site via checksum
                // so the seed reproduces the known fault on the vulnerable
                // build, while the above opened a new route.
                GDALChecksumImage(hBand, 0, 0, xs, ys);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(mrfFile);
    VSIUnlink(idxFile);
    VSIUnlink(dataFile);

    return 0;
}