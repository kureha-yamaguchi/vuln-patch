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

// Same bytes-to-API mapping as the reference harness: the raw buffer is
// mounted as /vsimem/test.tar and the source dataset opened from
// /vsitar//vsimem/test.tar/in . We diverge by driving that source through
// the ISIS3 WRITE path (CreateCopy -> ISIS3Dataset::BuildLabel -> the
// CPLJsonObject machinery named in the crash), a call sequence the
// reference target never makes, and by adding a reopen oracle.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp to avoid huge allocations / timeouts while still exercising
        // the label-building code path.
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        vsi_l_offset nPixels =
            static_cast<vsi_l_offset>(nXSize) * nYSize;

        if( nBands > 0 && nBands <= 16 &&
            nXSize > 0 && nYSize > 0 &&
            nPixels <= 1000000 )
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if( hDrv != nullptr )
            {
                const char* pszOut = "/vsimem/out.lbl";

                // First CreateCopy: this runs ISIS3Dataset::BuildLabel(),
                // which constructs/assigns/indexes CPLJsonObject instances,
                // i.e. the exact region named by the crash frames, through
                // an entry path (the writer) the reference harness never
                // touches.
                char** papszCO = nullptr;
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, pszOut, hSrcDS, FALSE, papszCO, nullptr, nullptr);
                CSLDestroy(papszCO);

                if( hOutDS != nullptr )
                {
                    GDALClose(hOutDS);

                    // Metamorphic / oracle round-trip: reopen what we just
                    // wrote. A correct writer must produce a label the
                    // reader accepts with matching geometry. If reopen fails
                    // on a file we just produced, or the dimensions drift,
                    // that is a real self-consistency violation no sanitizer
                    // reports.
                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if( hReopen != nullptr )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        const int rBands = poRe->GetRasterCount();
                        const int rX = poRe->GetRasterXSize();
                        const int rY = poRe->GetRasterYSize();

                        if( rBands != nBands || rX != nXSize || rY != nYSize )
                        {
                            CPLPopErrorHandler();
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip] geometry mismatch "
                                "after ISIS3 CreateCopy+reopen: "
                                "src(b=%d,x=%d,y=%d) dst(b=%d,x=%d,y=%d)\n",
                                nBands, nXSize, nYSize, rBands, rX, rY);
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                    else
                    {
                        // We successfully wrote an ISIS3 file but cannot read
                        // it back: the writer emitted a label its own reader
                        // rejects. Broken self-consistency.
                        CPLPopErrorHandler();
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip] ISIS3 CreateCopy "
                            "succeeded but reopen of the produced file "
                            "failed\n");
                        std::abort();
                    }
                }

                VSIUnlink(pszOut);
                // Clean up any sidecar raster the writer may have produced.
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.cbw");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}