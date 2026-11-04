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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if( !bInit )
    {
        int argc = 1;
        char* argv0 = const_cast<char*>("gdal_translate_fuzzer");
        char* argvArr[2] = { argv0, nullptr };
        char** argv = argvArr;
        LLVMFuzzerInitialize(&argc, &argv);
        bInit = true;
    }

    // Keep the reference harness byte-to-API mapping EXACTLY: the whole input
    // is the FUZZER_FRIENDLY_ARCHIVE tar mounted at /vsimem/test.tar .
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------
    // ROUTE 1 (H6 exploration): open the inner TIFF directly and call
    // the public GDALGetDataCoverageStatus on band 1 over the whole raster.
    // This drives GTiffRasterBand::IGetDataCoverageStatus -> IsBlockAvailable
    // along a public entry path CreateCopy does not take, BEFORE the anchor.
    // ---------------------------------------------------------------
    {
        GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hDS != nullptr )
        {
            int nBands = GDALGetRasterCount(hDS);
            int nXSize = GDALGetRasterXSize(hDS);
            int nYSize = GDALGetRasterYSize(hDS);
            if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if( hBand != nullptr )
                {
                    double dfPct = 0.0;
                    // Whole-raster window -> block ids up to nBlocks-1, the same
                    // index path the PoC exercises, through a different public API.
                    GDALGetDataCoverageStatus(
                        hBand, 0, 0, nXSize, nYSize, 0, &dfPct );

                    // Also probe a few sub-windows derived from the fuzz bytes so
                    // the fuzzer can vary the block-id range that reaches
                    // IsBlockAvailable.
                    if( size >= 8 )
                    {
                        unsigned ux = 0, uy = 0;
                        memcpy(&ux, data + (size - 8), 4);
                        memcpy(&uy, data + (size - 4), 4);
                        int xoff = (int)(ux % (unsigned)nXSize);
                        int yoff = (int)(uy % (unsigned)nYSize);
                        int xsz = nXSize - xoff;
                        int ysz = nYSize - yoff;
                        if( xsz > 0 && ysz > 0 )
                        {
                            GDALGetDataCoverageStatus(
                                hBand, xoff, yoff, xsz, ysz, 0, &dfPct );
                        }
                    }
                }
            }
            GDALClose(hDS);
        }
    }

    // ---------------------------------------------------------------
    // ROUTE 2 (anchor): reproduce the reference harness mapping so the
    // recorded PoC still triggers the CreateCopy coverage-scan path.
    // ---------------------------------------------------------------
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpCmd != nullptr )
        {
            const char* pszLine = nullptr;
            while( (pszLine = CPLReadLineL(fpCmd)) != nullptr )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpCmd);
        }

        if( papszArgv != nullptr )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if( psOptions )
            {
                GDALDatasetH hSrcDS =
                    GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
                if( hSrcDS != nullptr )
                {
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/out.tif", hSrcDS, psOptions, nullptr );
                    if( hOutDS != nullptr )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}