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

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Entry point: build an MRF (.mrf header + .lrc data) in /vsimem that wraps the
// raw fuzzed LERC2 blob, then wrap *that* MRF with a VRT warped dataset and run
// GDALChecksumImage over it.  This drives the same LERC2 decode (ReadTile /
// ReadTiles / Decode) reached by the PoC, but through a NEW route:
// VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer -> source IReadBlock,
// a public entry (GDALOpen on a .vrt) that no accepted harness exercises.

static void ensureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensureInit();

    if( size < 8 )
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- Carve a couple of controlling geometry values from the first bytes ---
    // Give the fuzzer the whole range for page / raster geometry so a mismatch
    // between the MRF page geometry, the embedded LERC header geometry, and the
    // VRT warped block geometry can be explored (H5/H9 root cause).  We clamp
    // only enough to keep allocations bounded, not to "safe" values.
    unsigned int g0 = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
    unsigned int g1 = (unsigned int)data[2] | ((unsigned int)data[3] << 8);

    int nXSize = (int)(g0 % 512u) + 1;   // 1..512
    int nYSize = (int)(g1 % 512u) + 1;   // 1..512

    // Data type selection (lets H1 wider-type overreads be reachable too).
    static const char* const apszDT[] = { "Byte", "UInt16", "Int16",
                                          "Int32", "UInt32", "Float32",
                                          "Float64" };
    const char* pszDT = apszDT[data[4] % 7];

    // Unique names per input so stale /vsimem state never leaks between runs.
    static unsigned int counter = 0;
    counter++;
    char szBase[64];
    snprintf(szBase, sizeof(szBase), "/vsimem/lercmrf_%u", counter);

    char szMRF[128], szData[128], szVRT[128];
    snprintf(szMRF,  sizeof(szMRF),  "%s.mrf", szBase);
    snprintf(szData, sizeof(szData), "%s.lrc", szBase);
    snprintf(szVRT,  sizeof(szVRT),  "%s.vrt", szBase);

    // --- 1) Write the raw fuzzed blob verbatim as the MRF data file. ---
    // This preserves the reference harness's byte-to-API mapping: the entire
    // (data, size) buffer becomes the single LERC2 tile that Decompress sees.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            szData,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
        if( fp )
            VSIFCloseL(fp);
    }

    // --- 2) Write the MRF header describing a single page == whole raster. ---
    // Page size equals raster size so there is exactly one tile, whose data is
    // the blob above, with offset 0 and size = blob length.  The LERC header
    // embedded in the blob declares its OWN geometry, which the fuzzer controls
    // independently -> the geometry-mismatch assumption is exercised.
    {
        CPLString osMRF;
        osMRF.Printf(
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
                "<Compression>LERC</Compression>"
                "<DataType>%s</DataType>"
                "<DataValues NoData=\"0\" />"
                "<DataFile>%s</DataFile>"
                "<IndexFile>%s</IndexFile>"
              "</Raster>"
              "<Rsets model=\"uniform\" />"
              "<GeoTags>"
                "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
              "</GeoTags>"
            "</MRF_META>",
            nXSize, nYSize, nXSize, nYSize, pszDT, szData, szBase,
            nXSize, nYSize );

        VSILFILE* fp = VSIFileFromMemBuffer(
            szMRF,
            reinterpret_cast<GByte*>(const_cast<char*>(osMRF.c_str())),
            osMRF.size(), FALSE );
        if( fp )
            VSIFCloseL(fp);
    }

    // --- 3) Build the index file so the single tile maps to the blob. ---
    // MRF .idx: big-endian (offset, size) pairs of GUInt64 per page.
    // One page here: offset 0, size = blob length.
    {
        unsigned char idx[16];
        memset(idx, 0, sizeof(idx));
        GUInt64 nSz = (GUInt64)size;
        // offset = 0 (idx[0..7] already zero)
        // size big-endian at idx[8..15]
        for( int i = 0; i < 8; i++ )
            idx[15 - i] = (unsigned char)((nSz >> (8 * i)) & 0xff);

        char szIdx[128];
        snprintf(szIdx, sizeof(szIdx), "%s.idx", szBase);
        VSILFILE* fp = VSIFOpenL(szIdx, "wb");
        if( fp )
        {
            VSIFWriteL(idx, 1, sizeof(idx), fp);
            VSIFCloseL(fp);
        }
    }

    // --- 4) ANCHOR: open the MRF directly and checksum it (reference-style). ---
    // This is the direct LERC decode route; on the vulnerable build the PoC
    // triggers the heap-buffer-overflow here, exactly as in the reference
    // harness, keeping the PoC a valid crashing seed.
    GDALDatasetH hMRF = GDALOpen(szMRF, GA_ReadOnly);
    if( hMRF )
    {
        int nB = GDALGetRasterCount(hMRF);
        if( nB > 0 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hMRF, 1);
            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            bool bDo = true;
            if( by > 0 && bx > 10 * 1024 * 1024 / by )
                bDo = false;
            if( bDo )
            {
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hMRF)),
                                  std::min(1024, GDALGetRasterYSize(hMRF)));
            }
        }
        GDALClose(hMRF);
    }

    // --- 5) NEW ROUTE: a VRT warped dataset wrapping the same MRF source. ---
    // VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer -> source IReadBlock
    // re-enters the LERC decode into fixed warp buffers through a public entry
    // point (GDALOpen on .vrt) that no accepted harness calls.  The VRT block
    // sizes are carved from the fuzz input so the warp buffer geometry can
    // disagree with both the MRF page and the embedded LERC header geometry.
    {
        int nWBlockX = (int)((unsigned int)data[5] % 256u) + 1;
        int nWBlockY = (int)((unsigned int)data[6] % 256u) + 1;

        CPLString osVRT;
        osVRT.Printf(
            "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" "
                        "subClass=\"VRTWarpedDataset\">"
              "<BlockXSize>%d</BlockXSize>"
              "<BlockYSize>%d</BlockYSize>"
              "<GeoTransform>0,1,0,%d,0,-1</GeoTransform>"
              "<VRTRasterBand dataType=\"%s\" band=\"1\" "
                            "subClass=\"VRTWarpedRasterBand\" />"
              "<GDALWarpOptions>"
                "<WarpMemoryLimit>6.71089e+07</WarpMemoryLimit>"
                "<ResampleAlg>NearestNeighbour</ResampleAlg>"
                "<WorkingDataType>%s</WorkingDataType>"
                "<SourceDataset relativeToVRT=\"0\">%s</SourceDataset>"
                "<Transformer>"
                  "<ApproxTransformer>"
                    "<MaxError>0.125</MaxError>"
                    "<BaseTransformer>"
                      "<GenImgProjTransformer>"
                        "<SrcGeoTransform>0,1,0,%d,0,-1</SrcGeoTransform>"
                        "<SrcInvGeoTransform>0,1,0,%d,0,-1</SrcInvGeoTransform>"
                        "<DstGeoTransform>0,1,0,%d,0,-1</DstGeoTransform>"
                        "<DstInvGeoTransform>0,1,0,%d,0,-1</DstInvGeoTransform>"
                      "</GenImgProjTransformer>"
                    "</BaseTransformer>"
                  "</ApproxTransformer>"
                "</Transformer>"
                "<BandList>"
                  "<BandMapping src=\"1\" dst=\"1\" />"
                "</BandList>"
              "</GDALWarpOptions>"
            "</VRTDataset>",
            nXSize, nYSize, nWBlockX, nWBlockY, nYSize,
            pszDT, pszDT, szMRF,
            nYSize, nYSize, nYSize, nYSize );

        VSILFILE* fp = VSIFileFromMemBuffer(
            szVRT,
            reinterpret_cast<GByte*>(const_cast<char*>(osVRT.c_str())),
            osVRT.size(), FALSE );
        if( fp )
            VSIFCloseL(fp);

        GDALDatasetH hVRT = GDALOpen(szVRT, GA_ReadOnly);
        if( hVRT )
        {
            int nB = GDALGetRasterCount(hVRT);
            if( nB > 0 )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hVRT, 1);
                int bx = 0, by = 0;
                GDALGetBlockSize(hBand, &bx, &by);
                bool bDo = true;
                if( by > 0 && bx > 10 * 1024 * 1024 / by )
                    bDo = false;
                if( bDo )
                {
                    // Drives VRTWarpedDataset::ProcessBlock for each block.
                    GDALChecksumImage(hBand, 0, 0,
                                      std::min(1024, GDALGetRasterXSize(hVRT)),
                                      std::min(1024, GDALGetRasterYSize(hVRT)));
                }
            }
            GDALClose(hVRT);
        }

        VSIUnlink(szVRT);
    }

    // --- cleanup /vsimem artefacts (we never freed buffers the lib owns). ---
    {
        char szIdx[128];
        snprintf(szIdx, sizeof(szIdx), "%s.idx", szBase);
        VSIUnlink(szIdx);
    }
    VSIUnlink(szData);
    VSIUnlink(szMRF);

    CPLPopErrorHandler();
    return 0;
}