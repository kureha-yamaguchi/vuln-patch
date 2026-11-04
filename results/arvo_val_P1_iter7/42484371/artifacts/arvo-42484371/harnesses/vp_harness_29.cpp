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

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        done = true;
    }
}

// Write a buffer into /vsimem, with the library owning its own copy.
static void WriteMem(const char* path, const void* buf, size_t len)
{
    VSILFILE* fp = VSIFOpenL(path, "wb");
    if (!fp) return;
    if (len)
        VSIFWriteL(buf, 1, len, fp);
    VSIFCloseL(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Derive small MRF page geometry from the first bytes of the input so the
    // fuzzer can vary the container geometry vs the embedded LERC2 header
    // geometry (the H9 mismatch we want to exercise).  Keep them tiny and
    // bounded so per-input work stays small, but DO NOT clamp to the embedded
    // header's values -- a deliberate disagreement is the point.
    int nSizeX = 1 + (data[0] & 0x1f);   // 1..32
    int nSizeY = 1 + (data[1] & 0x1f);   // 1..32
    int nPageX = 1 + (data[2] & 0x1f);   // 1..32
    int nPageY = 1 + (data[3] & 0x1f);   // 1..32
    int dtSel  = data[4] & 0x07;

    static const char* kDT[8] = {
        "Byte", "Byte", "UInt16", "Int16",
        "Int32", "UInt32", "Float32", "Float64"
    };
    const char* pszDT = kDT[dtSel];

    // Unique filenames per invocation to avoid stale /vsimem state across runs.
    static unsigned long counter = 0;
    counter++;
    char szBase[64];
    snprintf(szBase, sizeof(szBase), "/vsimem/t_%lu", counter);

    char szMRF[96], szDat[96], szIdx[96], szVRT[96];
    snprintf(szMRF, sizeof(szMRF), "%s.mrf", szBase);
    snprintf(szDat, sizeof(szDat), "%s.lrc", szBase);
    snprintf(szIdx, sizeof(szIdx), "%s.idx", szBase);
    snprintf(szVRT, sizeof(szVRT), "%s.vrt", szBase);

    // ---- 1) The LERC2 data file: the fuzzed blob verbatim (PoC byte mapping) ----
    // This is exactly the bytes the reference harness would feed the LERC2
    // decoder; it becomes the single tile's data.
    WriteMem(szDat, data, size);

    // ---- 2) The MRF index: one tile at offset 0, size = blob length ----
    // MRF .idx entries are 2 big-endian GUInt64: offset then size.
    {
        unsigned char idx[16];
        unsigned long long off = 0ULL;
        unsigned long long sz  = (unsigned long long)size;
        for (int i = 0; i < 8; i++)
            idx[i] = (unsigned char)((off >> (8 * (7 - i))) & 0xff);
        for (int i = 0; i < 8; i++)
            idx[8 + i] = (unsigned char)((sz >> (8 * (7 - i))) & 0xff);
        WriteMem(szIdx, idx, sizeof(idx));
    }

    // ---- 3) The MRF descriptor (.mrf XML) referencing our data + index ----
    {
        std::string osMRF;
        char tmp[1024];
        snprintf(tmp, sizeof(tmp),
            "<MRF_META>"
            "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataValues NoData=\"0\"/>"
            "<DataType>%s</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
            "</Raster>"
            "</MRF_META>",
            nSizeX, nSizeY, pszDT, nPageX, nPageY, szDat, szIdx);
        osMRF = tmp;
        WriteMem(szMRF, osMRF.data(), osMRF.size());
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- 4a) Direct MRF route: open and checksum (anchors the PoC on the
    //          LERC2 decode path exactly as the reference harness does). ----
    {
        GDALDatasetH hDS = GDALOpen(szMRF, GA_ReadOnly);
        if (hDS)
        {
            int nBands = std::min(1, GDALGetRasterCount(hDS));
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

    // ---- 4b) H9 route: a VRT warped dataset wrapping the MRF source, driving
    //          the SAME decode through VRTWarpedDataset::ProcessBlock ->
    //          WarpRegionToBuffer -> source IReadBlock. The VRT block sizes
    //          and output geometry come from the fuzzed bytes, so the warper's
    //          per-block buffer geometry can disagree with what the LERC2
    //          header forces the source IReadBlock to decode. ----
    {
        // Output raster size / block size carved from fuzz bytes (unclamped
        // against the embedded header geometry).
        int nVrtX  = 1 + (data[5] & 0x3f);   // 1..64
        int nVrtY  = 1 + (data[6] & 0x3f);   // 1..64
        int nBlkX  = 1 + (data[7] & 0x3f);   // 1..64
        int nBlkY  = 1 + (data[8] & 0x3f);   // 1..64

        std::string osVRT;
        char tmp[2048];
        snprintf(tmp, sizeof(tmp),
            "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" "
            "subClass=\"VRTWarpedDataset\">"
            "<BlockXSize>%d</BlockXSize>"
            "<BlockYSize>%d</BlockYSize>"
            "<VRTRasterBand dataType=\"%s\" band=\"1\" "
            "subClass=\"VRTWarpedRasterBand\"/>"
            "<GDALWarpOptions>"
            "<WarpMemoryLimit>6.5536e+07</WarpMemoryLimit>"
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
            "<BandMapping src=\"1\" dst=\"1\"/>"
            "</BandList>"
            "</GDALWarpOptions>"
            "</VRTDataset>",
            nVrtX, nVrtY, nBlkX, nBlkY, pszDT, pszDT, szMRF);
        osVRT = tmp;
        WriteMem(szVRT, osVRT.data(), osVRT.size());

        GDALDatasetH hVRT = GDALOpen(szVRT, GA_ReadOnly);
        if (hVRT)
        {
            int nBands = std::min(1, GDALGetRasterCount(hVRT));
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
    }

    CPLPopErrorHandler();

    // ---- cleanup: we own all /vsimem files; the library no longer holds them. ----
    VSIUnlink(szVRT);
    VSIUnlink(szMRF);
    VSIUnlink(szDat);
    VSIUnlink(szIdx);

    return 0;
}