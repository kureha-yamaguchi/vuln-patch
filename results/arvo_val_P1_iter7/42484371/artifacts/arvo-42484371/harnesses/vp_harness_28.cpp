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

// Build an MRF .mrf XML descriptor that embeds an inline LERC blob via a
// separate data file in /vsimem, then wrap it in a VRT warped dataset.
//
// ANCHOR: the raw fuzz bytes are written verbatim as the MRF data file
// (the LERC2 tile blob) just like the reference harness feeds (data,size)
// straight to GDALOpen of an MRF; the geometry/data-type come from the .mrf
// XML and the LERC2 header carved from the same bytes.
//
// EXPLORE (H9): we then open a VRT warped dataset that references the MRF,
// driving decode through VRTWarpedDataset::ProcessBlock ->
// WarpRegionToBuffer -> source IReadBlock -> LERC_Band::Decompress ->
// Lerc2::Decode -> ReadTiles -> ReadTile, a route none of the prior
// harnesses take.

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

// Name constants - persistent /vsimem files. We copy buffers (bCopy=TRUE via
// our own persistent allocations) so the library owns stable memory.
static const char* DATA_FILE  = "/vsimem/h9_data.lrc";
static const char* MRF_FILE   = "/vsimem/h9_test.mrf";
static const char* VRT_FILE   = "/vsimem/h9_test.vrt";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Carve geometry/data-type controlling fields from the first bytes.
    // Give the fuzzer the full range (do NOT clamp to "safe" values) - the
    // whole point is to let MRF page geometry and LERC header geometry
    // disagree, and to let block sizes be driven by fuzz bytes.
    //
    // We keep the sizes modest enough that the MRF checksum / checksum image
    // loop will actually run (bDoCheckSum requires block size not enormous).
    unsigned int rawX = ((unsigned int)data[0]) | ((unsigned int)data[1] << 8);
    unsigned int rawY = ((unsigned int)data[2]) | ((unsigned int)data[3] << 8);

    // Map into a usable but still fuzzer-influenced range [1..256].
    int nX = (int)(rawX % 256) + 1;
    int nY = (int)(rawY % 256) + 1;

    // VRT warped block sizes - independently carved, can disagree with MRF.
    int nVrtBlockX = (int)(data[4] % 256) + 1;
    int nVrtBlockY = (int)(data[5] % 256) + 1;

    // MRF page (block) sizes - independently carved.
    int nPageX = (int)(data[6] % 256) + 1;
    int nPageY = (int)(data[7] % 256) + 1;

    // Data type selector (drives LERC path; Byte keeps PoC dialect alive).
    static const char* kDataTypes[] = {
        "Byte", "UInt16", "Int16", "Int32", "UInt32", "Float32", "Float64"
    };
    const char* pszDT = kDataTypes[data[8] % 7];

    // 1) Write the fuzz bytes verbatim as the LERC data blob (anchor).
    //    VSIFileFromMemBuffer with FALSE borrows; to keep ownership safe we
    //    duplicate into library-managed memory via a copying write.
    {
        VSILFILE* fp = VSIFOpenL(DATA_FILE, "wb");
        if (!fp)
            return 0;
        VSIFWriteL(data, 1, size, fp);
        VSIFCloseL(fp);
    }

    // 2) Build the .mrf XML descriptor. The data section points at the data
    //    file; we deliberately let page geometry and raster geometry be
    //    fuzz-controlled and possibly inconsistent.
    {
        char szMRF[2048];
        snprintf(szMRF, sizeof(szMRF),
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\" />"
                "<Compression>LERC</Compression>"
                "<DataType>%s</DataType>"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\" />"
                "<DataValues NoData=\"0\" />"
              "</Raster>"
              "<GeoTags>"
                "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\" />"
              "</GeoTags>"
              "<Rsets model=\"uniform\" />"
              "<DataFile>%s</DataFile>"
              "<IndexFile>%s</IndexFile>"
            "</MRF_META>",
            nX, nY, pszDT, nPageX, nPageY, nX, nY, DATA_FILE, DATA_FILE);

        size_t mrflen = strlen(szMRF);
        // Copy into persistent /vsimem (library owns a stable copy).
        GByte* pMRFCopy = static_cast<GByte*>(VSIMalloc(mrflen));
        if (!pMRFCopy)
        {
            VSIUnlink(DATA_FILE);
            return 0;
        }
        memcpy(pMRFCopy, szMRF, mrflen);
        VSILFILE* fpMRF = VSIFileFromMemBuffer(MRF_FILE, pMRFCopy, mrflen, TRUE);
        if (fpMRF)
            VSIFCloseL(fpMRF);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 3) FIRST drive the anchor route (direct MRF open + checksum) with the
    //    exact bytes, mirroring the reference harness's byte->API mapping.
    {
        GDALDatasetH hDS = GDALOpen(MRF_FILE, GA_ReadOnly);
        if (hDS)
        {
            int nBands = std::min(10, GDALGetRasterCount(hDS));
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand)
                    GDALChecksumImage(hBand, 0, 0,
                        std::min(1024, GDALGetRasterXSize(hDS)),
                        std::min(1024, GDALGetRasterYSize(hDS)));
            }
            GDALClose(hDS);
        }
    }

    // 4) EXPLORE: build a VRT warped dataset wrapping the MRF, and drive
    //    decode through VRTWarpedDataset::ProcessBlock via GDALChecksumImage.
    {
        char szVRT[4096];
        snprintf(szVRT, sizeof(szVRT),
            "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" "
                "subClass=\"VRTWarpedDataset\">"
              "<BlockXSize>%d</BlockXSize>"
              "<BlockYSize>%d</BlockYSize>"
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
                        "<SrcGeoTransform>0,1,0,0,0,1</SrcGeoTransform>"
                        "<SrcInvGeoTransform>0,1,0,0,0,1</SrcInvGeoTransform>"
                        "<DstGeoTransform>0,1,0,0,0,1</DstGeoTransform>"
                        "<DstInvGeoTransform>0,1,0,0,0,1</DstInvGeoTransform>"
                      "</GenImgProjTransformer>"
                    "</BaseTransformer>"
                  "</ApproxTransformer>"
                "</Transformer>"
                "<BandList>"
                  "<BandMapping src=\"1\" dst=\"1\" />"
                "</BandList>"
              "</GDALWarpOptions>"
            "</VRTDataset>",
            nX, nY, nVrtBlockX, nVrtBlockY, pszDT, pszDT, MRF_FILE);

        size_t vrtlen = strlen(szVRT);
        GByte* pVRTCopy = static_cast<GByte*>(VSIMalloc(vrtlen));
        if (pVRTCopy)
        {
            memcpy(pVRTCopy, szVRT, vrtlen);
            VSILFILE* fpVRT =
                VSIFileFromMemBuffer(VRT_FILE, pVRTCopy, vrtlen, TRUE);
            if (fpVRT)
                VSIFCloseL(fpVRT);

            GDALDatasetH hVRT = GDALOpen(VRT_FILE, GA_ReadOnly);
            if (hVRT)
            {
                int nBands = std::min(10, GDALGetRasterCount(hVRT));
                for (int i = 0; i < nBands; i++)
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hVRT, i + 1);
                    if (hBand)
                        GDALChecksumImage(hBand, 0, 0,
                            std::min(1024, GDALGetRasterXSize(hVRT)),
                            std::min(1024, GDALGetRasterYSize(hVRT)));
                }
                GDALClose(hVRT);
            }
            VSIUnlink(VRT_FILE);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink(MRF_FILE);
    VSIUnlink(DATA_FILE);

    return 0;
}