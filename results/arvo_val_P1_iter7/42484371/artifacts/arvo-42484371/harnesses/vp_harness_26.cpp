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

// This harness probes H9: VRTWarpedDataset::ProcessBlock as a sibling route
// into the LERC2 decode region.  It wraps an in-memory MRF (whose data file is
// the fuzzed LERC2 blob -- the same byte-to-API mapping the reference harness
// uses: the raw (data,size) bytes become the LERC2 tile blob) in a VRT warped
// dataset, then drives GDALChecksumImage over the warped band so execution goes
// GDALChecksumImage -> GDALRasterIO -> VRTWarpedRasterBand::IReadBlock ->
// ProcessBlock -> WarpRegionToBuffer -> MRF source IReadBlock -> LERC_Band::
// Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        bInit = true;
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
    }
}

// Carve a small geometry from the first few fuzz bytes; leave the whole range
// open so the VRT block sizes / raster sizes can mismatch the embedded LERC
// header geometry (that mismatch is the assumption under test in H9/H5).
static int ReadU16(const uint8_t *p)
{
    return (int)(p[0] | (p[1] << 8));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // Controlling fields carved from the input (not clamped to safe values).
    int nX = ReadU16(data + 0);
    int nY = ReadU16(data + 2);
    int nBlockX = ReadU16(data + 4);
    int nBlockY = ReadU16(data + 6);

    // Keep the dimensions sane enough to actually build datasets and keep the
    // fuzzer fast, but still allow geometry disagreement with the LERC header.
    nX      = (nX      % 64) + 1;
    nY      = (nY      % 64) + 1;
    nBlockX = (nBlockX % 64) + 1;
    nBlockY = (nBlockY % 64) + 1;

    // The LERC blob is the whole input, exactly as the reference harness passes
    // (data,size) straight to the driver.  We must not re-encode or prefix it.
    const char* pszData = "/vsimem/lerc_h9.lrc";
    const char* pszMRF  = "/vsimem/lerc_h9.mrf";
    const char* pszVRT  = "/vsimem/lerc_h9.vrt";

    // Write the fuzzed bytes as the MRF data file (the tile blob).
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszData,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if( fp )
            VSIFCloseL(fp);
    }

    // Build the MRF descriptor (plain std::string, no CPLString dependency).
    {
        char szBuf[2048];
        snprintf(szBuf, sizeof(szBuf),
            "<MRF_META>"
            "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>/vsimem/lerc_h9.idx</IndexFile>"
            "</Raster>"
            "</MRF_META>",
            nX, nY, nBlockX, nBlockY, pszData);

        std::string osMRF(szBuf);

        VSILFILE* fp = VSIFileFromMemBuffer(
            pszMRF,
            reinterpret_cast<GByte*>(const_cast<char*>(osMRF.data())),
            static_cast<vsi_l_offset>(osMRF.size()), FALSE);
        if( fp )
            VSIFCloseL(fp);
        // osMRF stays alive; GDAL copies the bytes on open, but keep scope tight.
    }

    // Build an MRF index file so IReadBlock sees a non-zero tile.
    // The index entry is: offset (8 bytes big-endian) + size (8 bytes BE).
    {
        int nPagesX = (nX + nBlockX - 1) / nBlockX;
        int nPagesY = (nY + nBlockY - 1) / nBlockY;
        size_t nEntries = static_cast<size_t>(nPagesX) *
                          static_cast<size_t>(nPagesY);
        if( nEntries == 0 || nEntries > 4096 )
            nEntries = 1;

        size_t nIdxSize = nEntries * 16;
        GByte* pabyIdx = static_cast<GByte*>(VSIMalloc(nIdxSize));
        if( pabyIdx )
        {
            memset(pabyIdx, 0, nIdxSize);
            // Point every tile at offset 0, size = full blob.
            GUIntBig nOff = 0;
            GUIntBig nLen = static_cast<GUIntBig>(size);
            for( size_t e = 0; e < nEntries; e++ )
            {
                GByte* p = pabyIdx + e * 16;
                for( int b = 0; b < 8; b++ )
                    p[b]     = static_cast<GByte>((nOff >> (8 * (7 - b))) & 0xFF);
                for( int b = 0; b < 8; b++ )
                    p[8 + b] = static_cast<GByte>((nLen >> (8 * (7 - b))) & 0xFF);
            }

            VSILFILE* fp = VSIFileFromMemBuffer(
                "/vsimem/lerc_h9.idx", pabyIdx, nIdxSize, TRUE /*take ownership*/);
            if( fp )
                VSIFCloseL(fp);
            else
                VSIFree(pabyIdx);
        }
    }

    // Build a VRT warped dataset referencing the MRF source.  Geometry of the
    // VRT (and its block size) is deliberately allowed to differ from the MRF /
    // LERC header -- this is the H9 assumption we want to violate.
    {
        char szBuf[4096];
        snprintf(szBuf, sizeof(szBuf),
            "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" subClass=\"VRTWarpedDataset\">"
            "<GeoTransform>0,1,0,0,0,-1</GeoTransform>"
            "<BlockXSize>%d</BlockXSize>"
            "<BlockYSize>%d</BlockYSize>"
            "<VRTRasterBand dataType=\"Byte\" band=\"1\" subClass=\"VRTWarpedRasterBand\"/>"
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
            nX, nY, nBlockX, nBlockY, pszMRF);

        std::string osVRT(szBuf);

        VSILFILE* fp = VSIFileFromMemBuffer(
            pszVRT,
            reinterpret_cast<GByte*>(const_cast<char*>(osVRT.data())),
            static_cast<vsi_l_offset>(osVRT.size()), FALSE);
        if( fp )
            VSIFCloseL(fp);

        // Drive the warped-dataset route.
        GDALDatasetH hVRT = GDALOpen(pszVRT, GA_ReadOnly);
        if( hVRT )
        {
            int nBands = std::min(4, GDALGetRasterCount(hVRT));
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hVRT, i + 1);
                if( hBand )
                {
                    GDALChecksumImage(hBand, 0, 0,
                        std::min(256, GDALGetRasterXSize(hVRT)),
                        std::min(256, GDALGetRasterYSize(hVRT)));
                }
            }
            GDALClose(hVRT);
        }
    }

    // Also drive the direct MRF route so that if the VRT path short-circuits
    // (e.g. transformer construction fails), the same LERC decode region is
    // still exercised, preserving the PoC's byte-to-API mapping.
    {
        GDALDatasetH hMRF = GDALOpen(pszMRF, GA_ReadOnly);
        if( hMRF )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hMRF, 1);
            if( hBand )
            {
                GDALChecksumImage(hBand, 0, 0,
                    std::min(256, GDALGetRasterXSize(hMRF)),
                    std::min(256, GDALGetRasterYSize(hMRF)));
            }
            GDALClose(hMRF);
        }
    }

    // Clean up in-memory files.
    VSIUnlink(pszVRT);
    VSIUnlink(pszMRF);
    VSIUnlink(pszData);
    VSIUnlink("/vsimem/lerc_h9.idx");

    return 0;
}