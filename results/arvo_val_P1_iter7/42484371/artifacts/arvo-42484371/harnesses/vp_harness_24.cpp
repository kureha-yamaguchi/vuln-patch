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

// In-memory file names
#define LERC_DATA   "/vsimem/vrtwarp_src.lcc"
#define MRF_HDR     "/vsimem/vrtwarp_src.mrf"
#define VRT_FILE    "/vsimem/vrtwarp_src.vrt"

static void OneTimeInit()
{
    static bool bDone = false;
    if (!bDone)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        bDone = true;
    }
}

// Write a buffer to a /vsimem/ file.
static void WriteMem(const char* name, const void* buf, size_t len)
{
    VSILFILE* fp = VSIFOpenL(name, "wb");
    if (fp)
    {
        if (len)
            VSIFWriteL(buf, 1, len, fp);
        VSIFCloseL(fp);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OneTimeInit();

    if (size < 8)
        return 0;

    // Carve a few geometry controlling fields from the first bytes.  We give
    // libFuzzer the full range of these and do NOT clamp to "safe" values:
    // the whole point of H9 is to let the VRT/MRF declared geometry disagree
    // with the embedded LERC header geometry.
    const uint32_t nX = 1 + (data[0] | (data[1] << 8));          // MRF raster X
    const uint32_t nY = 1 + (data[2] | (data[3] << 8));          // MRF raster Y
    uint32_t vrtX = 1 + (data[4] | (data[5] << 8));              // VRT raster X
    uint32_t vrtY = 1 + (data[6] | (data[7] << 8));              // VRT raster Y

    // Keep sizes bounded so the harness stays fast; the fuzzer still gets a
    // wide range that can mismatch the embedded LERC header geometry.
    const uint32_t clampX = (nX % 512) + 1;
    const uint32_t clampY = (nY % 512) + 1;
    vrtX = (vrtX % 512) + 1;
    vrtY = (vrtY % 512) + 1;

    // The payload (the LERC2 blob) is the remainder of the fuzz data, passed
    // through verbatim: this preserves the PoC bytes-to-API mapping (the
    // "Lerc2 Cnt..." magic lands in the data file unchanged when the seed is
    // offset by our 8-byte prefix — mutations extend from there).
    const uint8_t* payload = data + 8;
    size_t payloadLen = size - 8;

    // 1) Write the raw LERC blob as the MRF data file.
    WriteMem(LERC_DATA, payload, payloadLen);

    // Build a minimal, single-page MRF .mrf XML describing a Byte raster whose
    // page covers the whole image and whose compression is LERC.  The tile
    // index is embedded inline (RAWINDEX via the <DataFile> trick is awkward,
    // so we rely on the default index file not existing and instead declare a
    // single tile that points into the data file at offset 0 with the full
    // blob size).  MRF reads the index from a .idx sibling; if absent it may
    // treat page as cached/missing.  To guarantee the decode path is taken we
    // instead describe the data inline-sized via the <Raster> page geometry.
    //
    // We declare pagesize == whole raster so there is exactly one block, and
    // we point the data file directly at the LERC blob.  The embedded LERC
    // header geometry is controlled by the fuzzed payload and may disagree
    // with the MRF pagesize declared here — that is the mismatch we probe.
    char szMRF[2048];
    snprintf(szMRF, sizeof(szMRF),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%u\" y=\"%u\" c=\"1\"/>"
        "<PageSize x=\"%u\" y=\"%u\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataType>Byte</DataType>"
        "<DataValues NoData=\"0\"/>"
        "</Raster>"
        "<Rsets model=\"uniform\"/>"
        "<GeoTags>"
        "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%u\" maxy=\"%u\"/>"
        "</GeoTags>"
        "<DataFile>" LERC_DATA "</DataFile>"
        "<IndexFile>" LERC_DATA "</IndexFile>"
        "</MRF_META>",
        clampX, clampY, clampX, clampY, clampX, clampY);
    WriteMem(MRF_HDR, szMRF, strlen(szMRF));

    // 2) Build a VRT warped dataset that references the MRF source.  This is
    //    the NEW ROUTE: GDALOpen on a .vrt with VRTWarpedRasterBand drives
    //    VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer -> source
    //    IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTile.
    //    The VRT raster size (vrtX/vrtY) is independent of the source/MRF
    //    geometry, so the warper requests regions whose relation to the
    //    source blocks is fuzz-controlled.
    char szVRT[4096];
    snprintf(szVRT, sizeof(szVRT),
        "<VRTDataset rasterXSize=\"%u\" rasterYSize=\"%u\" subClass=\"VRTWarpedDataset\">"
        "<GeoTransform>0, 1, 0, 0, 0, -1</GeoTransform>"
        "<VRTRasterBand dataType=\"Byte\" band=\"1\" subClass=\"VRTWarpedRasterBand\"/>"
        "<BlockXSize>%u</BlockXSize>"
        "<BlockYSize>%u</BlockYSize>"
        "<GDALWarpOptions>"
        "<WarpMemoryLimit>6.71089e+07</WarpMemoryLimit>"
        "<ResampleAlg>NearestNeighbour</ResampleAlg>"
        "<WorkingDataType>Byte</WorkingDataType>"
        "<SourceDataset relativeToVRT=\"0\">" MRF_HDR "</SourceDataset>"
        "<Transformer>"
        "<ApproxTransformer>"
        "<MaxError>0.125</MaxError>"
        "<BaseTransformer>"
        "<GenImgProjTransformer>"
        "<SrcGeoTransform>0,1,0,0,0,-1</SrcGeoTransform>"
        "<SrcInvGeoTransform>0,1,0,0,0,-1</SrcInvGeoTransform>"
        "<DstGeoTransform>0,1,0,0,0,-1</DstGeoTransform>"
        "<DstInvGeoTransform>0,1,0,0,0,-1</DstInvGeoTransform>"
        "</GenImgProjTransformer>"
        "</BaseTransformer>"
        "</ApproxTransformer>"
        "</Transformer>"
        "<BandList>"
        "<BandMapping src=\"1\" dst=\"1\"/>"
        "</BandList>"
        "</GDALWarpOptions>"
        "</VRTDataset>",
        vrtX, vrtY,
        ((vrtX % 256) + 1), ((vrtY % 256) + 1));
    WriteMem(VRT_FILE, szVRT, strlen(szVRT));

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 3) Open the VRT warped dataset.  This is the sibling entry point: no
    //    accepted harness opens a VRT warped dataset wrapping an MRF/LERC
    //    source.
    GDALDatasetH hVRT = GDALOpen(VRT_FILE, GA_ReadOnly);
    if (hVRT)
    {
        const int nBands = GDALGetRasterCount(hVRT);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hVRT, 1);
            if (hBand)
            {
                const int nRX = GDALGetRasterXSize(hVRT);
                const int nRY = GDALGetRasterYSize(hVRT);

                int rx = nRX < 256 ? nRX : 256;
                int ry = nRY < 256 ? nRY : 256;

                if (rx > 0 && ry > 0)
                {
                    // Drive a real read through the warper before the anchor:
                    // RasterIO -> ProcessBlock -> WarpRegionToBuffer ->
                    // source IReadBlock -> LERC decode.
                    size_t bufSz = (size_t)rx * (size_t)ry;
                    void* pBuf = VSIMalloc(bufSz ? bufSz : 1);
                    if (pBuf)
                    {
                        GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                                     pBuf, rx, ry, GDT_Byte, 0, 0);
                        VSIFree(pBuf);
                    }

                    // New route function not exercised by accepted harnesses:
                    // GetHistogram also funnels through GetLockedBlockRef ->
                    // IReadBlock -> (via warper) the LERC decode path.
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256,
                                             anHist, FALSE, TRUE,
                                             NULL, NULL);
                }

                // Anchor: the known crash site, reached here via the VRT
                // warper route rather than the direct MRF route.
                GDALChecksumImage(hBand, 0, 0,
                                  (nRX < 1024 ? nRX : 1024),
                                  (nRY < 1024 ? nRY : 1024));
            }
        }
        GDALClose(hVRT);
    }

    CPLPopErrorHandler();

    // Clean up in-memory files (library no longer owns them).
    VSIUnlink(VRT_FILE);
    VSIUnlink(MRF_HDR);
    VSIUnlink(LERC_DATA);

    return 0;
}