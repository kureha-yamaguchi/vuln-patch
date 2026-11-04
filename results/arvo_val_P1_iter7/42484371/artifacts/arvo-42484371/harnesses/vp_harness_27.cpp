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

// Route H9: drive the fuzzed LERC2 blob into the decode region through a
// VRT *warped* dataset (VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer ->
// source MRF band IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
// ReadTiles -> ReadTile).  This opens a new public entry point (GDALOpen on a
// .vrt wrapping an in-memory MRF) that no accepted harness uses, while keeping
// the recorded PoC's byte-to-API mapping: the raw (data,size) bytes are the
// LERC2 tile blob stored in the MRF data file verbatim.

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        CPLPushErrorHandler(CPLQuietErrorHandler);
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // --- carve controlling geometry fields from the first bytes ---
    // These intentionally feed the fuzzer full range so that the MRF page
    // geometry / VRT block geometry can disagree with the embedded LERC2
    // header geometry (the H9 assumption: dst buffer sized by container
    // geometry, writes driven by header geometry).
    int nXSize = 1 + (data[0] & 0x3f);        // 1..64
    int nYSize = 1 + (data[1] & 0x3f);        // 1..64
    int nPageX = 1 + (data[2] & 0x3f);        // page/block geometry
    int nPageY = 1 + (data[3] & 0x3f);

    // Unique filenames per invocation to avoid /vsimem collisions.
    static unsigned int counter = 0;
    counter++;
    char szBase[64];
    snprintf(szBase, sizeof(szBase), "/vsimem/h9_%u", counter);

    std::string osMRFName = std::string(szBase) + ".mrf";
    std::string osDataName = std::string(szBase) + ".lrc";
    std::string osIdxName  = std::string(szBase) + ".idx";
    std::string osVRTName  = std::string(szBase) + ".vrt";

    // --- 1) Write the LERC2 tile blob (the fuzzed bytes, verbatim) as the
    //        MRF data file.  VSIFileFromMemBuffer with bTakeOwnership=FALSE
    //        borrows the buffer, so we must copy the bytes into a buffer whose
    //        lifetime we hand to the library (bTakeOwnership=TRUE). ---
    {
        GByte *pabyData = static_cast<GByte *>(VSIMalloc(size ? size : 1));
        if (pabyData == nullptr)
            return 0;
        memcpy(pabyData, data, size);
        VSILFILE *fpData =
            VSIFileFromMemBuffer(osDataName.c_str(), pabyData, size, TRUE);
        if (fpData == nullptr)
        {
            VSIFree(pabyData);
            return 0;
        }
        VSIFCloseL(fpData);
    }

    // --- 2) Write an index file describing a single tile at offset 0 of the
    //        whole data blob.  MRF idx is big-endian pairs of (offset,size) as
    //        64-bit values per tile.  One tile. ---
    {
        GUIntBig nOffset = 0;
        GUIntBig nTileSize = size;
        unsigned char idx[16];
        for (int i = 0; i < 8; i++)
            idx[i] = static_cast<unsigned char>((nOffset >> (8 * (7 - i))) & 0xff);
        for (int i = 0; i < 8; i++)
            idx[8 + i] = static_cast<unsigned char>((nTileSize >> (8 * (7 - i))) & 0xff);

        GByte *pabyIdx = static_cast<GByte *>(VSIMalloc(sizeof(idx)));
        if (pabyIdx == nullptr)
            return 0;
        memcpy(pabyIdx, idx, sizeof(idx));
        VSILFILE *fpIdx =
            VSIFileFromMemBuffer(osIdxName.c_str(), pabyIdx, sizeof(idx), TRUE);
        if (fpIdx == nullptr)
        {
            VSIFree(pabyIdx);
            return 0;
        }
        VSIFCloseL(fpIdx);
    }

    // --- 3) Build the MRF descriptor XML.  Container geometry (RasterSize /
    //        PageSize) is taken from the fuzzed geometry fields and need not
    //        match the embedded LERC2 header. ---
    {
        char szMRF[2048];
        snprintf(szMRF, sizeof(szMRF),
                 "<MRF_META>"
                 "<Raster>"
                 "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
                 "<Compression>LERC</Compression>"
                 "<DataType>Byte</DataType>"
                 "<DataValues NoData=\"0\"/>"
                 "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
                 "</Raster>"
                 "<Rsets model=\"uniform\"/>"
                 "<GeoTags>"
                 "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
                 "</GeoTags>"
                 "<DataFile>%s</DataFile>"
                 "<IndexFile>%s</IndexFile>"
                 "</MRF_META>",
                 nXSize, nYSize, nPageX, nPageY, nXSize, nYSize,
                 osDataName.c_str(), osIdxName.c_str());

        size_t nMRFLen = strlen(szMRF);
        GByte *pabyMRF = static_cast<GByte *>(VSIMalloc(nMRFLen));
        if (pabyMRF == nullptr)
            return 0;
        memcpy(pabyMRF, szMRF, nMRFLen);
        VSILFILE *fpMRF =
            VSIFileFromMemBuffer(osMRFName.c_str(), pabyMRF, nMRFLen, TRUE);
        if (fpMRF == nullptr)
        {
            VSIFree(pabyMRF);
            return 0;
        }
        VSIFCloseL(fpMRF);
    }

    // --- 4) Build a VRT *warped* dataset that references the MRF source.
    //        GDALChecksumImage on this dataset drives
    //        VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer ->
    //        source band IReadBlock -> LERC decode. ---
    {
        // VRT block sizes (the fuzzer owns these) may disagree with the MRF
        // page geometry, exercising the container/geometry mismatch route.
        int nVRTBlockX = 1 + (data[4] & 0x3f);
        int nVRTBlockY = 1 + (data[5] & 0x3f);

        char szVRT[4096];
        snprintf(szVRT, sizeof(szVRT),
                 "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" "
                 "subClass=\"VRTWarpedDataset\">"
                 "<SRS>EPSG:4326</SRS>"
                 "<GeoTransform>0,1,0,0,0,-1</GeoTransform>"
                 "<BlockXSize>%d</BlockXSize>"
                 "<BlockYSize>%d</BlockYSize>"
                 "<VRTRasterBand dataType=\"Byte\" band=\"1\" "
                 "subClass=\"VRTWarpedRasterBand\"/>"
                 "<GDALWarpOptions>"
                 "<WarpMemoryLimit>6.71089e+07</WarpMemoryLimit>"
                 "<ResampleAlg>NearestNeighbour</ResampleAlg>"
                 "<WorkingDataType>Byte</WorkingDataType>"
                 "<SourceDataset relativeToVRT=\"0\">%s</SourceDataset>"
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
                 nXSize, nYSize, nVRTBlockX, nVRTBlockY, osMRFName.c_str());

        size_t nVRTLen = strlen(szVRT);
        GByte *pabyVRT = static_cast<GByte *>(VSIMalloc(nVRTLen));
        if (pabyVRT == nullptr)
            return 0;
        memcpy(pabyVRT, szVRT, nVRTLen);
        VSILFILE *fpVRT =
            VSIFileFromMemBuffer(osVRTName.c_str(), pabyVRT, nVRTLen, TRUE);
        if (fpVRT == nullptr)
        {
            VSIFree(pabyVRT);
            return 0;
        }
        VSIFCloseL(fpVRT);
    }

    // --- 5) Open the warped VRT and drive a checksum: this is the new route
    //        through VRTWarpedDataset::ProcessBlock into the LERC decode. ---
    GDALDatasetH hDS = GDALOpen(osVRTName.c_str(), GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBY <= 0 || nBX > 10 * 1024 * 1024 / nBY)
                continue;
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
        GDALClose(hDS);
    }

    // Also drive the MRF source directly as a second route into the same
    // decode region (direct IReadBlock path), so the fixed build keeps
    // exploring if the VRT open was rejected.
    GDALDatasetH hMRF = GDALOpen(osMRFName.c_str(), GA_ReadOnly);
    if (hMRF != nullptr)
    {
        const int nBands = std::min(4, GDALGetRasterCount(hMRF));
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hMRF, i + 1);
            if (hBand == nullptr)
                continue;
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBY <= 0 || nBX > 10 * 1024 * 1024 / nBY)
                continue;
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hMRF)),
                              std::min(1024, GDALGetRasterYSize(hMRF)));
        }
        GDALClose(hMRF);
    }

    // --- clean up /vsimem (library owns the buffers we handed it) ---
    VSIUnlink(osVRTName.c_str());
    VSIUnlink(osMRFName.c_str());
    VSIUnlink(osIdxName.c_str());
    VSIUnlink(osDataName.c_str());

    return 0;
}