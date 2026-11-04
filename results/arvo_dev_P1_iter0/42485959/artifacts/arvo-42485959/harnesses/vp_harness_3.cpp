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

// Drive the SAME PoC bytes (a FUZZER_FRIENDLY_ARCHIVE containing "in") into the
// ISIS3 driver's WRITE path (BuildLabel -> CPLJsonObject::{operator=,insert,add,
// operator[]}), a call sequence the reference read-only harness never makes.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness's byte->API mapping exactly: the raw bytes are
    // the tar archive placed in /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Guard against pathologically large rasters so we stress the label
        // machinery, not the pixel copy.
        vsi_l_offset nPixels =
            static_cast<vsi_l_offset>(poSrcDS->GetRasterXSize()) *
            poSrcDS->GetRasterYSize();
        int nBands = poSrcDS->GetRasterCount();

        if( nBands > 0 && nBands <= 16 &&
            nPixels > 0 && nPixels <= 1000000 )
        {
            // Build a GDALTranslate that writes ISIS3 output. This reaches
            // ISIS3Dataset::Create -> BuildLabel -> CPLJsonObject machinery,
            // a path no existing harness drives with fuzzed labels.
            char** papszArgv = NULL;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);

            if( psOptions )
            {
                int bUsageError = FALSE;
                const char* pszOut = "/vsimem/out.lbl";
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");

                GDALDatasetH hOutDS = GDALTranslate(
                    pszOut, hSrcDS, psOptions, &bUsageError);

                if( hOutDS != NULL )
                {
                    // Metamorphic oracle: a dataset we just wrote must expose
                    // the same geometry we asked the driver to write. Any
                    // disagreement means BuildLabel / CPLJsonObject produced an
                    // inconsistent label — a correctness bug no sanitizer flags.
                    GDALDataset* poOut =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    int outX = poOut->GetRasterXSize();
                    int outY = poOut->GetRasterYSize();
                    int outB = poOut->GetRasterCount();

                    int srcX = poSrcDS->GetRasterXSize();
                    int srcY = poSrcDS->GetRasterYSize();
                    int srcB = nBands;

                    if( outX != srcX || outY != srcY || outB != srcB )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_roundtrip_geometry] "
                            "wrote %dx%dx%d but read back %dx%dx%d\n",
                            srcX, srcY, srcB, outX, outY, outB);
                        std::abort();
                    }

                    GDALClose(hOutDS);

                    // Re-open what we wrote: BuildLabel's output must parse back
                    // through the ISIS3 open path without losing the geometry.
                    GDALDatasetH hReopen =
                        GDALOpen(pszOut, GA_ReadOnly);
                    if( hReopen != NULL )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        if( poRe->GetRasterXSize() != srcX ||
                            poRe->GetRasterYSize() != srcY ||
                            poRe->GetRasterCount()  != srcB )
                        {
                            fprintf(stderr,
                                "[oracle:isis3_reopen_geometry] "
                                "wrote %dx%dx%d reopened %dx%dx%d\n",
                                srcX, srcY, srcB,
                                poRe->GetRasterXSize(),
                                poRe->GetRasterYSize(),
                                poRe->GetRasterCount());
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }

                GDALTranslateOptionsFree(psOptions);
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
            }

            CSLDestroy(papszArgv);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}