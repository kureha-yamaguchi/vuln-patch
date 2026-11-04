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
    // Anchor: keep the reference harness's bytes->API mapping. The PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar containing an "in" member; put the raw bytes
    // into /vsimem the same way so the recorded seed stays valid.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source raster out of the tar archive, as the reference does.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        // Guard against pathologically large rasters that would make the
        // creation path allocate huge buffers / time out, before we drive
        // the NEW route.
        int nBands = GDALGetRasterCount(hSrcDS);
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);

        const double dfPixels = static_cast<double>(nXSize) *
                                static_cast<double>(nYSize) *
                                static_cast<double>(nBands < 1 ? 1 : nBands);

        if( nXSize > 0 && nYSize > 0 && nBands > 0 &&
            nBands <= 16 && dfPixels <= 1000000.0 )
        {
            // ---- NEW ROUTE: ISIS3 create-copy path ----
            // GDALCreateCopy into the ISIS3 driver drives ISIS3Dataset::BuildLabel
            // and the CPLJsonObject machinery (add / insert / operator[] /
            // operator=), which the open/translate harnesses never reach.
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if( hDrv != NULL )
            {
                const char* apszModes[] = { NULL, "PDS4", "ISIS3", "GeoTIFF" };
                char** papszOptions = NULL;

                // Vary label-storage mode using a byte from the input so the
                // fuzzer can steer which BuildLabel sub-path is taken; keep the
                // first iteration (mode==NULL, driver default) as the primary
                // route the recorded seed exercises.
                for( size_t i = 0; i < sizeof(apszModes)/sizeof(apszModes[0]); ++i )
                {
                    char** papszThis = CSLDuplicate(papszOptions);
                    if( apszModes[i] != NULL )
                        papszThis = CSLSetNameValue(papszThis,
                                                    "DATA_LOCATION",
                                                    apszModes[i]);

                    CPLString osOut;
                    osOut.Printf("/vsimem/out_%u.lbl", (unsigned)i);

                    GDALDatasetH hOut = GDALCreateCopy(
                        hDrv, osOut.c_str(), hSrcDS,
                        FALSE, papszThis, NULL, NULL);

                    if( hOut != NULL )
                    {
                        // Touch the freshly-built metadata so the label the
                        // driver assembled is actually materialised/read back.
                        char** papszDomains = GDALGetMetadataDomainList(hOut);
                        if( papszDomains != NULL )
                        {
                            for( char** p = papszDomains; *p != NULL; ++p )
                                GDALGetMetadata(hOut, *p);
                            CSLDestroy(papszDomains);
                        }
                        GDALClose(hOut);
                    }

                    CSLDestroy(papszThis);

                    VSIUnlink(osOut.c_str());
                    // Companion files the ISIS3 driver may emit.
                    {
                        CPLString osImg;
                        osImg.Printf("/vsimem/out_%u.cub", (unsigned)i);
                        VSIUnlink(osImg.c_str());
                        CPLString osData;
                        osData.Printf("/vsimem/out_%u.img", (unsigned)i);
                        VSIUnlink(osData.c_str());
                    }
                }

                CSLDestroy(papszOptions);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}