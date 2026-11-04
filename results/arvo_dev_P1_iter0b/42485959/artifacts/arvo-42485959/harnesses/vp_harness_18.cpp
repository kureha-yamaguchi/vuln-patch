#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar whose "in" member is the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

    const int nBandsSrc = poSrcDS->GetRasterCount();
    const int nXSrc = poSrcDS->GetRasterXSize();
    const int nYSrc = poSrcDS->GetRasterYSize();

    // Guard against absurdly large rasters so we stay inside the driver code
    // paths rather than OOMing the allocator.
    const vsi_l_offset nPixels =
        static_cast<vsi_l_offset>(nXSrc) * static_cast<vsi_l_offset>(nYSrc);
    const bool bSmallEnough =
        nBandsSrc >= 1 && nBandsSrc <= 16 &&
        nXSrc >= 1 && nYSrc >= 1 &&
        nPixels <= static_cast<vsi_l_offset>(1024) * 1024;

    // DIVERGE from the generic translate harness: drive the SAME parsed
    // dataset state into the ISIS3 *writer* via GDALCreateCopy. This forces
    // ISIS3Dataset::BuildLabel(), which constructs CPLJsonObject objects and
    // exercises operator[], insert(), add() and operator= in the touched
    // region -- a different entry path than GDALOpen alone.
    GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
    if( hISIS3 != nullptr && bSmallEnough )
    {
        const char* pszOut = "/vsimem/out.lbl";

        // Vary creation options from the fuzzed bytes so mutations explore
        // different label-building branches.
        char** papszCO = nullptr;
        if( size > 0 )
        {
            if( data[0] & 0x01 )
                papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL");
            if( size > 1 && (data[1] & 0x01) )
                papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL", "YES");
            else
                papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL", "NO");
            if( size > 2 && (data[2] & 0x01) )
                papszCO = CSLSetNameValue(papszCO, "USE_SRC_HISTORY", "YES");
            if( size > 3 && (data[3] & 0x01) )
                papszCO = CSLSetNameValue(papszCO, "ADD_GDAL_HISTORY", "NO");
        }

        GDALDatasetH hOut = GDALCreateCopy( hISIS3, pszOut, hSrcDS,
                                            FALSE, papszCO, nullptr, nullptr );
        CSLDestroy(papszCO);

        if( hOut != nullptr )
        {
            // Metamorphic / invariant oracle: a correct writer must preserve
            // raster geometry. Reopen the just-written ISIS3 product and
            // compare dimensions/band count to the source. Any correct
            // implementation satisfies this regardless of label contents.
            GDALClose(hOut);

            GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
            if( hReopen != nullptr )
            {
                GDALDataset* poReopen =
                    reinterpret_cast<GDALDataset*>(hReopen);
                const int nBandsR = poReopen->GetRasterCount();
                const int nXR = poReopen->GetRasterXSize();
                const int nYR = poReopen->GetRasterYSize();

                if( nXR != nXSrc || nYR != nYSrc || nBandsR != nBandsSrc )
                {
                    fprintf(stderr,
                        "[oracle:isis3_roundtrip_geometry] "
                        "src=%dx%dx%d reopen=%dx%dx%d\n",
                        nXSrc, nYSrc, nBandsSrc, nXR, nYR, nBandsR);
                    std::abort();
                }

                GDALClose(hReopen);
            }
        }

        // Clean up any emitted products (label + possible external image).
        VSIUnlink(pszOut);
        VSIUnlink("/vsimem/out.cub");
        VSIUnlink("/vsimem/out.img");
    }

    // Also exercise the generic translate path with a benign bounded output,
    // re-entering the driver a second time so re-entrant CPLJsonObject use is
    // covered along a different call order than the writer path above.
    if( bSmallEnough )
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions )
        {
            int bUsageError = FALSE;
            GDALDatasetH hT = GDALTranslate("/vsimem/trans.lbl", hSrcDS,
                                            psOptions, &bUsageError);
            if( hT != nullptr )
                GDALClose(hT);
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);

        VSIUnlink("/vsimem/trans.lbl");
        VSIUnlink("/vsimem/trans.cub");
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}