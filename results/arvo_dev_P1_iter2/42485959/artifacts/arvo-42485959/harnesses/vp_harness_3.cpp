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
    // FUZZER_FRIENDLY_ARCHIVE tar image placed in /vsimem, members read via
    // /vsitar. This keeps the recorded PoC a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the "in" member as a source dataset, exactly like the reference
    // harness does for GDALTranslate.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        // NEW ROUTE: instead of running the generic GDALTranslate path, drive
        // the same parsed source dataset through the ISIS3 driver's
        // CreateCopy(), which exercises ISIS3Dataset::BuildLabel() and the
        // CPLJsonObject insert/operator[]/add machinery in the touched region
        // -- a path the translate fuzzer never takes.
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != NULL )
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

            // Bound the output size the same spirit as -limit_outsize: skip
            // absurdly large rasters so we actually get into the label-building
            // code rather than dying on allocation.
            vsi_l_offset nSize =
                static_cast<vsi_l_offset>(poSrcDS->GetRasterCount()) *
                poSrcDS->GetRasterXSize() *
                poSrcDS->GetRasterYSize();
            if( poSrcDS->GetRasterCount() > 0 )
                nSize *= GDALGetDataTypeSizeBytes(
                    poSrcDS->GetRasterBand(1)->GetRasterDataType());

            if( nSize <= 10 * 1000 * 1000 )
            {
                const char* pszOut = "/vsimem/isis3_out.lbl";

                // Vary creation options a little from the fuzzed bytes so the
                // fuzzer can explore different label-building branches
                // (attached vs detached label, etc.) around the anchor.
                char** papszOpts = NULL;
                if( size > 0 && (data[0] & 0x01) )
                    papszOpts = CSLAddString(papszOpts, "DATA_LOCATION=EXTERNAL");
                else
                    papszOpts = CSLAddString(papszOpts, "DATA_LOCATION=LABEL");
                if( size > 1 && (data[1] & 0x01) )
                    papszOpts = CSLAddString(papszOpts, "USE_SRC_LABEL=YES");
                else
                    papszOpts = CSLAddString(papszOpts, "USE_SRC_LABEL=NO");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS, FALSE, papszOpts, NULL, NULL);

                if( hOutDS != NULL )
                {
                    // Re-open the freshly built ISIS3 label to run the parser
                    // (which also constructs CPLJsonObject instances) against
                    // the just-serialized label -- a light round-trip exercise
                    // of the same region.
                    GDALClose(hOutDS);

                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if( hReopen != NULL )
                        GDALClose(hReopen);

                    GDALDeleteDataset(hISIS3, pszOut);
                }

                CSLDestroy(papszOpts);
                VSIUnlink(pszOut);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}