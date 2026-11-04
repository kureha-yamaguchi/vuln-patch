#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

// Same bytes->API mapping as the reference harness: the (data,size) buffer is a
// FUZZER_FRIENDLY_ARCHIVE tar mounted at /vsimem/test.tar, with the raster at
// "/vsitar//vsimem/test.tar/in". We diverge by driving the parsed dataset into
// the ISIS3 *writer* (BuildLabel via CreateCopy/Translate to ISIS3) and by
// adding a metamorphic open->write->reopen oracle.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the PoC's byte-to-API mapping verbatim.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpenEx(
        "/vsitar//vsimem/test.tar/in",
        GDAL_OF_RASTER | GDAL_OF_READONLY, nullptr, nullptr, nullptr);

    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurdly large rasters so the writer path does not try
        // to allocate enormous buffers (and so we stay within -limit_outsize
        // spirit of the reference harness).
        bool bReasonable =
            nBands >= 0 && nBands <= 32 &&
            nXSize >= 0 && nXSize <= 4096 &&
            nYSize >= 0 && nYSize <= 4096 &&
            (static_cast<vsi_l_offset>(nXSize) * nYSize) <= 1000000;

        if( bReasonable && nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // EXPLORE BEFORE ANCHOR: drive the SAME parsed dataset into the
            // ISIS3 writer path (BuildLabel / operator[] / add / insert on
            // CPLJsonObject), a call graph the reference harness never reaches.
            const char* apszTO[] = {
                "-of", "ISIS3",
                "-outsize", "4", "4",      // keep output tiny
                "-ot", "Byte",
                nullptr
            };
            char** papszArgv = const_cast<char**>(apszTO);

            GDALTranslateOptions* psOpts =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if( psOpts )
            {
                int bUsageError = FALSE;
                const char* pszOut = "/vsimem/out_isis3.lbl";
                GDALDatasetH hOut = GDALTranslate(
                    pszOut, hSrcDS, psOpts, &bUsageError);

                if( hOut != nullptr )
                {
                    GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOut);

                    // Snapshot geometry before close.
                    const int nOutBands = poOut->GetRasterCount();
                    const int nOutX = poOut->GetRasterXSize();
                    const int nOutY = poOut->GetRasterYSize();

                    GDALClose(hOut);
                    hOut = nullptr;

                    // METAMORPHIC: re-open what the ISIS3 writer produced. A
                    // correct writer must emit a self-consistent, re-readable
                    // dataset whose geometry matches what it reported on
                    // creation. No sanitizer checks this relation.
                    GDALDatasetH hRe = GDALOpenEx(
                        pszOut, GDAL_OF_RASTER | GDAL_OF_READONLY,
                        nullptr, nullptr, nullptr);

                    if( hRe != nullptr )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hRe);
                        const int rBands = poRe->GetRasterCount();
                        const int rX = poRe->GetRasterXSize();
                        const int rY = poRe->GetRasterYSize();

                        if( rX != nOutX || rY != nOutY || rBands != nOutBands )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "written (%d x %d x %d) != reread (%d x %d x %d)\n",
                                nOutX, nOutY, nOutBands, rX, rY, rBands);
                            std::abort();
                        }

                        // Idempotence-ish: a second translate of the reread
                        // ISIS3 to ISIS3 must also succeed and keep geometry.
                        GDALTranslateOptions* psOpts2 =
                            GDALTranslateOptionsNew(papszArgv, nullptr);
                        if( psOpts2 )
                        {
                            int bUsageError2 = FALSE;
                            const char* pszOut2 = "/vsimem/out_isis3_2.lbl";
                            GDALDatasetH hOut2 = GDALTranslate(
                                pszOut2, hRe, psOpts2, &bUsageError2);
                            if( hOut2 != nullptr )
                            {
                                GDALDataset* poOut2 =
                                    reinterpret_cast<GDALDataset*>(hOut2);
                                const int oX = poOut2->GetRasterXSize();
                                const int oY = poOut2->GetRasterYSize();
                                GDALClose(hOut2);

                                if( oX != rX || oY != rY )
                                {
                                    fprintf(stderr,
                                        "[oracle:isis3-reencode-stability] "
                                        "reread (%d x %d) != re-encoded (%d x %d)\n",
                                        rX, rY, oX, oY);
                                    std::abort();
                                }
                            }
                            GDALTranslateOptionsFree(psOpts2);
                            VSIUnlink(pszOut2);
                        }

                        GDALClose(hRe);
                    }
                    VSIUnlink(pszOut);
                }
                GDALTranslateOptionsFree(psOpts);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out_isis3.lbl");
    VSIUnlink("/vsimem/out_isis3_2.lbl");

    return 0;
}