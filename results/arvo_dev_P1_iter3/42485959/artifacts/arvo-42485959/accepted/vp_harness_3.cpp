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
    // Anchor: same bytes->API mapping as the reference harness.
    // The PoC is a FUZZER_FRIENDLY_ARCHIVE tar containing member 'in'.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the archive member 'in' exactly as the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        // Carve a few controlling bytes from the tail of the fuzz input to
        // vary creation options passed to the ISIS3 writer. These feed the
        // metadata/label path (ISIS3Dataset::BuildLabel) which populates the
        // CPLJsonObject tree with add()/insert() using file-derived sizes and
        // keys. Do NOT clamp them to "safe" values -- hand the fuzzer the
        // whole range.
        char** papszCO = NULL;

        if( size >= 4 )
        {
            // Let a carved byte toggle whether a GDAL metadata source is used
            // for the ISIS3 label, which drives BuildLabel through the add()
            // array/group branch rather than the plain-label branch.
            unsigned char sel = data[size - 1];
            if( sel & 0x01 )
                papszCO = CSLAddString(papszCO, "DATA_LOCATION=EXTERNAL");
            else if( sel & 0x02 )
                papszCO = CSLAddString(papszCO, "DATA_LOCATION=GEOTIFF");
            else
                papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");

            if( sel & 0x04 )
                papszCO = CSLAddString(papszCO, "USE_SRC_MAPPING=YES");
            if( sel & 0x08 )
                papszCO = CSLAddString(papszCO, "USE_SRC_HISTORY=YES");
            if( sel & 0x10 )
                papszCO = CSLAddString(papszCO, "ADD_GDAL_HISTORY=YES");
        }

        // Route in: the ISIS3 writer. GDALCreateCopy on the ISIS3 driver calls
        // ISIS3Dataset::BuildLabel(), which constructs the CPLJsonObject label
        // tree directly from the (attacker-controlled) source metadata/label,
        // appending array/group entries via CPLJsonObject::add -- the assigned
        // sibling site H4. No accepted harness drives this path.
        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if( hDrv != NULL )
        {
            // Pull the source metadata first so the label-building code sees
            // the parsed, file-derived structures (this is the state that add()
            // trusts). Read across all domains to maximise what BuildLabel
            // copies into the JSON tree.
            char** papszDomains = GDALGetMetadataDomainList(hSrcDS);
            for( char** p = papszDomains; p && *p; ++p )
            {
                GDALGetMetadata(hSrcDS, *p);
            }
            CSLDestroy(papszDomains);

            GDALDatasetH hOutDS = GDALCreateCopy(
                hDrv, "/vsimem/out.lbl", hSrcDS,
                FALSE, papszCO, NULL, NULL);

            if( hOutDS != NULL )
            {
                // Re-open and pull metadata from the freshly written label so
                // that the just-built CPLJsonObject tree is parsed back,
                // exercising operator[]/lookup on the keys add() placed.
                GDALClose(hOutDS);

                GDALDatasetH hReopen =
                    GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                if( hReopen != NULL )
                {
                    char** papszD2 = GDALGetMetadataDomainList(hReopen);
                    for( char** p = papszD2; p && *p; ++p )
                        GDALGetMetadata(hReopen, *p);
                    CSLDestroy(papszD2);
                    GDALClose(hReopen);
                }
            }
        }

        CSLDestroy(papszCO);
        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    // ISIS3 external/geotiff data locations may create a side file.
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}