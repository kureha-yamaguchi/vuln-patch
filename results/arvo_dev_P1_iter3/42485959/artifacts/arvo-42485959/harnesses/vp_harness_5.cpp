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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping: drop the whole buffer
    // into a tar in /vsimem and open the member named "in" with the ISIS3
    // driver (selected automatically from the label bytes carved from input).
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Carve a few controlling fields from the head of the fuzz input.
    // These drive the ISIS3 CreateCopy / Create path (BuildLabel) with
    // attacker-controlled sizing and option values -- NOT clamped to safe
    // ranges, so libFuzzer can push them out of bounds.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");

    if( hISIS3 != NULL )
    {
        // ROUTE 1: force BuildLabel via CreateCopy of the opened source into
        // an ISIS3 output. This exercises ISIS3Dataset::BuildLabel on the
        // metadata parsed from the fuzzed input, reaching the CPLJsonObject
        // tree construction/insert path from the write side (uncovered).
        if( hSrcDS != NULL )
        {
            // Pull some creation-option values from the fuzzed bytes so the
            // label-building code sees attacker-influenced keys/values.
            char** papszOptions = NULL;

            if( size >= 8 )
            {
                // USE_SRC_LABEL=YES causes BuildLabel to merge the (fuzzed)
                // source label metadata into the new CPLJsonObject tree --
                // the exact trust-the-parsed-label assumption under test.
                papszOptions = CSLAddString(papszOptions,
                                            (data[0] & 1) ? "USE_SRC_LABEL=YES"
                                                          : "USE_SRC_LABEL=NO");
                papszOptions = CSLAddString(papszOptions,
                                            (data[1] & 1) ? "DATA_LOCATION=LABEL"
                                                          : "DATA_LOCATION=EXTERNAL");
                papszOptions = CSLAddString(papszOptions,
                                            (data[2] & 1) ? "TILED=YES"
                                                          : "TILED=NO");
            }

            GDALDatasetH hOutDS = GDALCreateCopy(
                hISIS3, "/vsimem/out_copy.lbl", hSrcDS,
                FALSE, papszOptions, NULL, NULL );
            if( hOutDS != NULL )
            {
                // Closing flushes -> BuildLabel runs here as well.
                GDALClose(hOutDS);
            }
            CSLDestroy(papszOptions);

            // Re-open the freshly written ISIS3 product to force a label
            // re-parse / rebuild round-trip.
            GDALDatasetH hReopen = GDALOpen("/vsimem/out_copy.lbl", GA_ReadOnly);
            if( hReopen != NULL )
            {
                // Drive the label metadata through the public metadata API,
                // which iterates the CPLJsonObject-backed domains.
                char** papszDom = GDALGetMetadataDomainList(hReopen);
                for( char** p = papszDom; p && *p; ++p )
                {
                    GDALGetMetadata(hReopen, *p);
                }
                CSLDestroy(papszDom);
                GDALClose(hReopen);
            }
            VSIUnlink("/vsimem/out_copy.lbl");
            VSIUnlink("/vsimem/out_copy.cub");
        }

        // ROUTE 2: direct Create() with dimensions carved from the fuzz bytes.
        // GDALCreate on the ISIS3 driver builds a label from scratch sized by
        // these fields -- a BuildLabel path that CreateCopy-of-source does not
        // cover. Do NOT clamp: let the fuzzer push XSize/YSize/bands wild.
        if( size >= 14 )
        {
            int nXSize = (int)(data[4] | (data[5] << 8));
            int nYSize = (int)(data[6] | (data[7] << 8));
            int nBands = (int)(data[8]);

            GDALDataType eType = GDT_Byte;
            switch( data[9] % 5 )
            {
                case 0: eType = GDT_Byte;    break;
                case 1: eType = GDT_Int16;   break;
                case 2: eType = GDT_UInt16;  break;
                case 3: eType = GDT_Float32; break;
                case 4: eType = GDT_Int32;   break;
            }

            char** papszCreate = NULL;
            papszCreate = CSLAddString(papszCreate,
                                       (data[10] & 1) ? "DATA_LOCATION=LABEL"
                                                      : "DATA_LOCATION=EXTERNAL");
            papszCreate = CSLAddString(papszCreate,
                                       (data[11] & 1) ? "TILED=YES" : "TILED=NO");

            GDALDatasetH hCreateDS = GDALCreate(
                hISIS3, "/vsimem/out_create.lbl",
                nXSize, nYSize, nBands, eType, papszCreate );
            if( hCreateDS != NULL )
            {
                // Closing flushes the header -> BuildLabel executes on
                // the attacker-sized geometry.
                GDALClose(hCreateDS);
                VSIUnlink("/vsimem/out_create.lbl");
                VSIUnlink("/vsimem/out_create.cub");
            }
            CSLDestroy(papszCreate);
        }
    }

    if( hSrcDS != NULL )
        GDALClose(hSrcDS);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}