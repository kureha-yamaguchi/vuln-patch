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

// Public C API declared in gdal.h; drive the block-decode region through a
// route the accepted harnesses do not take.
extern "C" int CPL_STDCALL GDALGetRandomRasterSample(
    GDALRasterBandH, int, float *);

static void OneTimeInit()
{
    static bool bDone = false;
    if (bDone) return;
    bDone = true;
    GDALAllRegister();
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    CPLPushErrorHandler(CPLQuietErrorHandler);
}

// Build an MRF .mrf XML header. The pagesize X/Y and raster size are carved
// from the fuzz bytes so the container geometry can disagree with the
// embedded LERC2 header geometry (H5).
static CPLString BuildMRF(int rasterX, int rasterY, int pageX, int pageY,
                          const char *dataFile, const char *idxFile)
{
    char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataValues NoData=\"0\"/>"
          "</Raster>"
          "<Rsets model=\"uniform\"/>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
          "<DataFile>%s</DataFile>"
          "<IndexFile>%s</IndexFile>"
        "</MRF_META>",
        rasterX, rasterY, pageX, pageY, rasterX, rasterY, dataFile, idxFile);
    return CPLString(buf);
}

// Write the MRF index file. Each tile entry is 16 bytes: big-endian offset
// (8) then big-endian size (8). We point tile 0 at offset 0 of the data file
// with size = payload length so IReadBlock reads the whole LERC blob.
static void WriteBE64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)((v >> (8 * (7 - i))) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OneTimeInit();

    // Need a few control bytes plus a LERC payload.
    if (size < 8)
        return 0;

    // Carve container geometry from the first control bytes, giving the
    // fuzzer the whole small-but-nonzero range so MRF pagesize and the
    // embedded LERC header geometry can diverge arbitrarily.
    int pageX = 1 + (data[0] % 64);     // MRF page width
    int pageY = 1 + (data[1] % 64);     // MRF page height
    int rasterX = pageX;                // single page in X
    int rasterY = pageY;                // single page in Y
    // Occasionally make the raster span multiple pages (extra blocks).
    if (data[2] & 1) rasterX = pageX * (1 + (data[3] % 3));
    if (data[2] & 2) rasterY = pageY * (1 + (data[4] % 3));

    // The remainder (after our control bytes) is the raw LERC2 blob, passed
    // through verbatim as the data-file content. The PoC bytes land here
    // unchanged (shifted past the control prefix), keeping the bytes->API
    // mapping that makes the PoC a valid seed for the LERC decoder.
    const size_t kCtrl = 5;
    const uint8_t *payload = data + kCtrl;
    size_t payloadLen = size - kCtrl;
    if (payloadLen == 0)
        return 0;

    // Unique vsimem filenames for this input to avoid cross-run aliasing.
    static unsigned long counter = 0;
    unsigned long id = counter++;
    char mrfName[64], datName[64], idxName[64];
    snprintf(mrfName, sizeof(mrfName), "/vsimem/t_%lu.mrf", id);
    snprintf(datName, sizeof(datName), "/vsimem/t_%lu.lrc", id);
    snprintf(idxName, sizeof(idxName), "/vsimem/t_%lu.idx", id);

    // Data file = raw LERC blob.
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            datName,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(payload)),
            payloadLen, FALSE);
        if (fp) VSIFCloseL(fp);
    }

    // Index file: enough 16-byte entries to cover all blocks of the raster.
    {
        int nBlocksX = (rasterX + pageX - 1) / pageX;
        int nBlocksY = (rasterY + pageY - 1) / pageY;
        if (nBlocksX < 1) nBlocksX = 1;
        if (nBlocksY < 1) nBlocksY = 1;
        // Cap to keep per-input work small.
        if (nBlocksX > 16) nBlocksX = 16;
        if (nBlocksY > 16) nBlocksY = 16;
        size_t nEntries = (size_t)nBlocksX * nBlocksY;
        size_t idxBytes = nEntries * 16;
        uint8_t *idx = static_cast<uint8_t *>(VSIMalloc(idxBytes));
        if (!idx) {
            VSIUnlink(datName);
            return 0;
        }
        memset(idx, 0, idxBytes);
        // Every block points at the same LERC blob (offset 0, full size).
        for (size_t i = 0; i < nEntries; i++) {
            WriteBE64(idx + i * 16 + 0, 0);                 // offset
            WriteBE64(idx + i * 16 + 8, (uint64_t)payloadLen); // size
        }
        VSILFILE *fp = VSIFileFromMemBuffer(idxName, idx, idxBytes, TRUE);
        if (fp) VSIFCloseL(fp);
    }

    // MRF XML header.
    {
        CPLString mrf = BuildMRF(rasterX, rasterY, pageX, pageY,
                                 datName, idxName);
        VSILFILE *fp = VSIFileFromMemBuffer(
            mrfName,
            reinterpret_cast<GByte *>(const_cast<char *>(mrf.c_str())),
            mrf.size(), FALSE);
        if (fp) VSIFCloseL(fp);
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
                int bx = 0, by = 0;
                GDALGetBlockSize(hBand, &bx, &by);
                // Guard against absurd block geometry.
                if (bx > 0 && by > 0 && bx <= 4096 && by <= 4096)
                {
                    // NEW ROUTE: GDALGetRandomRasterSample drives
                    // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress
                    // -> Lerc2::Decode -> ReadTiles -> ReadTile, i.e. the
                    // same crash region via a public entry point no accepted
                    // harness takes. The MRF/LERC geometry mismatch (H5) is
                    // exercised when the embedded LERC header nCols/nRows
                    // disagree with the MRF page size this block buffer was
                    // sized from.
                    int nSamples = 32;
                    float *paf = static_cast<float *>(
                        VSIMalloc(sizeof(float) * nSamples));
                    if (paf)
                    {
                        GDALGetRandomRasterSample(hBand, nSamples, paf);
                        VSIFree(paf);
                    }

                    // Then the anchored route (checksum) so the recorded PoC
                    // still reproduces the known crash on the vulnerable build
                    // once the new route above has run.
                    GDALChecksumImage(
                        hBand, 0, 0,
                        std::min(1024, GDALGetRasterXSize(hDS)),
                        std::min(1024, GDALGetRasterYSize(hDS)));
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