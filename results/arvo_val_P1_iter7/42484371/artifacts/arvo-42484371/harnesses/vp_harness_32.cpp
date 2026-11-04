#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// The recorded PoC is a raw LERC2 blob. The reference harness feeds (data,size)
// to GDALOpen of an in-memory file. For the MRF/LERC driver to decode this blob
// it must be wrapped in an MRF descriptor (.mrf XML) that references a data file
// whose content is exactly the blob (no re-encoding, no prefix). This harness
// builds that container in-memory and then additionally wraps it in a VRT
// warped dataset (VRTWarpedRasterBand) so that decoding is driven through
// VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer -> source IReadBlock,
// a route into the LERC decode region no accepted harness takes.

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // --- carve controlling geometry fields from the fuzz bytes (unclamped) ---
    // Use a few leading bytes to drive the MRF page geometry and VRT block size,
    // so the fuzzer can create container/header geometry mismatches (H9/H5).
    // The LERC2 header's own nCols/nRows live inside the blob (bytes ~ offsets
    // after "Lerc2 " magic) and the fuzzer mutates those freely.
    int nXSize = 1 + (data[0] & 0x3f);        // 1..64
    int nYSize = 1 + (data[1] & 0x3f);        // 1..64
    int nPageX = 1 + (data[2] & 0x3f);        // 1..64
    int nPageY = 1 + (data[3] & 0x3f);        // 1..64

    // Data file = the raw blob bytes verbatim (this is what IReadBlock reads and
    // hands to LERC_Band::Decompress). Keep the PoC bytes untouched.
    const char* pszDataFile = "/vsimem/lerc_data.lrc";
    const char* pszMRFFile  = "/vsimem/lerc_test.mrf";
    const char* pszVRTFile  = "/vsimem/lerc_test.vrt";

    // Write the raw blob into the data file. VSIFileFromMemBuffer with FALSE
    // borrows the pointer; the library keeps it only for the lifetime of the
    // handle, but to avoid any lifetime issue we copy into a VSI-owned buffer.
    {
        GByte* pabyCopy = static_cast<GByte*>(VSIMalloc(size));
        if( !pabyCopy )
            return 0;
        memcpy(pabyCopy, data, size);
        VSILFILE* fpData = VSIFileFromMemBuffer(
            pszDataFile, pabyCopy, static_cast<vsi_l_offset>(size), TRUE);
        if( fpData )
            VSIFCloseL(fpData);
        else
            VSIFree(pabyCopy);
    }

    // Build an MRF descriptor that references the data file. The MRF driver
    // computes the tile index internally; with a single page covering the whole
    // raster and Offset 0 / size = blob length, IReadBlock reads our blob and
    // routes it to LERC_Band::Decompress.
    {
        char szMRF[2048];
        snprintf(szMRF, sizeof(szMRF),
            "<MRF_META>"
            "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataValues NoData=\"0\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
            "</Raster>"
            "</MRF_META>",
            nXSize, nYSize, nPageX, nPageY, pszDataFile, pszDataFile);

        size_t nMRFLen = strlen(szMRF);
        GByte* pabyMRF = static_cast<GByte*>(VSIMalloc(nMRFLen));
        if( pabyMRF )
        {
            memcpy(pabyMRF, szMRF, nMRFLen);
            VSILFILE* fpMRF = VSIFileFromMemBuffer(
                pszMRFFile, pabyMRF, static_cast<vsi_l_offset>(nMRFLen), TRUE);
            if( fpMRF )
                VSIFCloseL(fpMRF);
            else
                VSIFree(pabyMRF);
        }
    }

    // Build a VRT warped dataset wrapping the MRF source. This drives decode
    // through VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer. The block
    // size is carved from the fuzz bytes so container/VRT geometry can disagree
    // with the embedded LERC header geometry (the H9 assumption).
    {
        char szVRT[4096];
        snprintf(szVRT, sizeof(szVRT),
            "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" subClass=\"VRTWarpedDataset\">"
            "<BlockXSize>%d</BlockXSize>"
            "<BlockYSize>%d</BlockYSize>"
            "<VRTRasterBand dataType=\"Byte\" band=\"1\" subClass=\"VRTWarpedRasterBand\"/>"
            "<GDALWarpOptions>"
            "<WarpMemoryLimit>6.71089e+07</WarpMemoryLimit>"
            "<ResampleAlg>NearestNeighbour</ResampleAlg>"
            "<WorkingDataType>Byte</WorkingDataType>"
            "<SourceDataset relativeToVRT=\"0\">%s</SourceDataset>"
            "<BandList>"
            "<BandMapping src=\"1\" dst=\"1\"/>"
            "</BandList>"
            "</GDALWarpOptions>"
            "</VRTDataset>",
            nXSize, nYSize, nPageX, nPageY, pszMRFFile);

        size_t nVRTLen = strlen(szVRT);
        GByte* pabyVRT = static_cast<GByte*>(VSIMalloc(nVRTLen));
        if( pabyVRT )
        {
            memcpy(pabyVRT, szVRT, nVRTLen);
            VSILFILE* fpVRT = VSIFileFromMemBuffer(
                pszVRTFile, pabyVRT, static_cast<vsi_l_offset>(nVRTLen), TRUE);
            if( fpVRT )
                VSIFCloseL(fpVRT);
            else
                VSIFree(pabyVRT);
        }
    }

    // --- Route 1: VRT warped dataset -> ProcessBlock -> source LERC decode ---
    GDALDatasetH hVRT = GDALOpen(pszVRTFile, GA_ReadOnly);
    if( hVRT )
    {
        int nBands = GDALGetRasterCount(hVRT);
        for( int i = 0; i < nBands && i < 4; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hVRT, i + 1);
            if( hBand )
            {
                GDALChecksumImage(hBand, 0, 0,
                    std::min(1024, GDALGetRasterXSize(hVRT)),
                    std::min(1024, GDALGetRasterYSize(hVRT)));
            }
        }
        GDALClose(hVRT);
    }

    // --- Route 2: direct MRF/LERC decode, to keep the anchor reachable even
    //     if the VRT open fails on some mutation. This re-drives the same bytes
    //     through IReadBlock -> Decompress -> Lerc2::Decode -> ReadTiles ->
    //     ReadTile. ---
    GDALDatasetH hMRF = GDALOpen(pszMRFFile, GA_ReadOnly);
    if( hMRF )
    {
        int nBands = GDALGetRasterCount(hMRF);
        for( int i = 0; i < nBands && i < 4; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hMRF, i + 1);
            if( hBand )
            {
                GDALChecksumImage(hBand, 0, 0,
                    std::min(1024, GDALGetRasterXSize(hMRF)),
                    std::min(1024, GDALGetRasterYSize(hMRF)));
            }
        }
        GDALClose(hMRF);
    }

    // Clean up in-memory files so repeated runs stay fast and leak-free.
    VSIUnlink(pszVRTFile);
    VSIUnlink(pszMRFFile);
    VSIUnlink(pszDataFile);

    return 0;
}