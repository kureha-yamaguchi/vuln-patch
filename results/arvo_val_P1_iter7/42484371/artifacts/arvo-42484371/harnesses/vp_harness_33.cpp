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

static void do_checksum(GDALDatasetH hDS)
{
    if( !hDS )
        return;
    const int nBands = std::min(10, GDALGetRasterCount(hDS));
    bool bDoCheckSum = true;
    if( nBands > 0 )
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize( GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize );
        if( nBlockYSize == 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
            bDoCheckSum = false;
    }
    if( bDoCheckSum )
    {
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i+1);
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ----------------------------------------------------------------
    // ANCHOR: exactly the reference harness's byte-to-API mapping.
    // Write the raw fuzz bytes as the MRF data blob into /vsimem, then
    // GDALOpen it as an MRF so the PoC reaches LERC_Band::Decompress ->
    // Lerc2::Decode -> ReadTiles -> ReadTile the same way as the seed.
    // ----------------------------------------------------------------
    const char* pszMainMem = "/vsimem/gdal_mrf_main";
    {
        VSILFILE* fp = VSIFileFromMemBuffer( pszMainMem,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE );
        if( fp )
            VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen( pszMainMem, GA_ReadOnly );
    if( hDS )
    {
        // Primary anchor path: plain MRF checksum (same as reference).
        do_checksum(hDS);
    }

    // ----------------------------------------------------------------
    // EXPLORE (H9): drive the SAME bytes into VRTWarpedDataset::ProcessBlock
    // -> WarpRegionToBuffer -> source IReadBlock, a path the reference
    // harness never takes.  We build a VRT warped dataset in memory that
    // references the MRF dataset just opened, then checksum that, which
    // reaches ProcessBlock / GetLockedBlockRef on the warped band whose
    // source is the (untrusted) LERC/MRF decoder.
    // ----------------------------------------------------------------
    if( hDS )
    {
        // We need a persistent copy of the blob so that the VRT warped
        // dataset (which may keep the source open) does not read freed
        // memory.  Make an owned copy in /vsimem.
        const char* pszSrcMem = "/vsimem/gdal_mrf_src";
        {
            GByte* pabyCopy = static_cast<GByte*>(VSIMalloc(size ? size : 1));
            if( pabyCopy )
            {
                if( size )
                    memcpy(pabyCopy, data, size);
                // TRUE => VSIMemHandle takes ownership of pabyCopy and frees it
                VSILFILE* fp = VSIFileFromMemBuffer( pszSrcMem, pabyCopy,
                    static_cast<vsi_l_offset>(size), TRUE );
                if( fp )
                    VSIFCloseL(fp);
                else
                    VSIFree(pabyCopy);
            }
        }

        // Only attempt the warp route if the source is a sane raster.
        int nSrcXSize = GDALGetRasterXSize(hDS);
        int nSrcYSize = GDALGetRasterYSize(hDS);
        int nSrcBands = GDALGetRasterCount(hDS);

        if( nSrcXSize > 0 && nSrcYSize > 0 && nSrcBands > 0 &&
            nSrcXSize <= 4096 && nSrcYSize <= 4096 )
        {
            // Carve a desired VRT block size from the tail of the fuzz
            // input so the fuzzer can drive the warped block geometry
            // (the controlling field for H9's ProcessBlock buffer sizing).
            unsigned bx = 256, by = 256;
            if( size >= 4 )
            {
                bx = 1u + (static_cast<unsigned>(data[size-1]) |
                           (static_cast<unsigned>(data[size-2]) << 8));
                by = 1u + (static_cast<unsigned>(data[size-3]) |
                           (static_cast<unsigned>(data[size-4]) << 8));
                bx = (bx % 1024u) + 1u;
                by = (by % 1024u) + 1u;
            }

            std::string osVRT;
            char szBuf[1024];
            snprintf(szBuf, sizeof(szBuf),
                "<VRTDataset rasterXSize=\"%d\" rasterYSize=\"%d\" subClass=\"VRTWarpedDataset\">\n",
                nSrcXSize, nSrcYSize);
            osVRT += szBuf;
            snprintf(szBuf, sizeof(szBuf),
                "  <BlockXSize>%u</BlockXSize>\n  <BlockYSize>%u</BlockYSize>\n",
                bx, by);
            osVRT += szBuf;

            const char* pszDType = GDALGetDataTypeName(
                GDALGetRasterDataType(GDALGetRasterBand(hDS, 1)));
            if( pszDType == NULL )
                pszDType = "Byte";

            int nWarpBands = std::min(4, nSrcBands);
            for( int b = 1; b <= nWarpBands; b++ )
            {
                snprintf(szBuf, sizeof(szBuf),
                    "  <VRTRasterBand dataType=\"%s\" band=\"%d\" subClass=\"VRTWarpedRasterBand\"/>\n",
                    pszDType, b);
                osVRT += szBuf;
            }

            osVRT += "  <GDALWarpOptions>\n";
            osVRT += "    <WarpMemoryLimit>1048576</WarpMemoryLimit>\n";
            osVRT += "    <ResampleAlg>NearestNeighbour</ResampleAlg>\n";
            snprintf(szBuf, sizeof(szBuf),
                "    <WorkingDataType>%s</WorkingDataType>\n", pszDType);
            osVRT += szBuf;
            snprintf(szBuf, sizeof(szBuf),
                "    <SourceDataset relativeToVRT=\"0\">%s</SourceDataset>\n",
                "/vsimem/gdal_mrf_src");
            osVRT += szBuf;
            osVRT += "    <Transformer>\n";
            osVRT += "      <ApproxTransformer>\n";
            osVRT += "        <MaxError>0.125</MaxError>\n";
            osVRT += "        <BaseTransformer>\n";
            osVRT += "          <GenImgProjTransformer>\n";
            osVRT += "            <SrcGeoTransform>0,1,0,0,0,1</SrcGeoTransform>\n";
            osVRT += "            <SrcInvGeoTransform>0,1,0,0,0,1</SrcInvGeoTransform>\n";
            osVRT += "            <DstGeoTransform>0,1,0,0,0,1</DstGeoTransform>\n";
            osVRT += "            <DstInvGeoTransform>0,1,0,0,0,1</DstInvGeoTransform>\n";
            osVRT += "          </GenImgProjTransformer>\n";
            osVRT += "        </BaseTransformer>\n";
            osVRT += "      </ApproxTransformer>\n";
            osVRT += "    </Transformer>\n";

            osVRT += "    <BandList>\n";
            for( int b = 1; b <= nWarpBands; b++ )
            {
                snprintf(szBuf, sizeof(szBuf),
                    "      <BandMapping src=\"%d\" dst=\"%d\"/>\n", b, b);
                osVRT += szBuf;
            }
            osVRT += "    </BandList>\n";
            osVRT += "  </GDALWarpOptions>\n";
            osVRT += "</VRTDataset>\n";

            // Own the VRT XML bytes in /vsimem (TRUE => handle owns the copy).
            const char* pszVRTMem = "/vsimem/gdal_warp.vrt";
            {
                size_t nVRTLen = osVRT.size();
                GByte* pabyVRT = static_cast<GByte*>(VSIMalloc(nVRTLen ? nVRTLen : 1));
                if( pabyVRT )
                {
                    if( nVRTLen )
                        memcpy(pabyVRT, osVRT.data(), nVRTLen);
                    VSILFILE* fp = VSIFileFromMemBuffer( pszVRTMem, pabyVRT,
                        static_cast<vsi_l_offset>(nVRTLen), TRUE );
                    if( fp )
                        VSIFCloseL(fp);
                    else
                        VSIFree(pabyVRT);
                }
            }

            GDALDatasetH hVRT = GDALOpen( pszVRTMem, GA_ReadOnly );
            if( hVRT )
            {
                // This drives VRTWarpedDataset::ProcessBlock ->
                // WarpRegionToBuffer -> source IReadBlock (LERC decode).
                do_checksum(hVRT);
                GDALClose(hVRT);
            }

            VSIUnlink(pszVRTMem);
            VSIUnlink(pszSrcMem);
        }
        else
        {
            VSIUnlink("/vsimem/gdal_mrf_src");
        }

        GDALClose(hDS);
    }

    VSIUnlink(pszMainMem);

    CPLPopErrorHandler();
    return 0;
}