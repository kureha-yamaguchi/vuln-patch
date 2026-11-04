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
    if( size < 8 )
        return 0;

    // Same bytes-to-API mapping as the reference harness: the whole input is
    // the /vsimem tar archive, with the raster payload at member "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset exactly as the reference harness names it.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp to a sane size so we don't allocate huge buffers; this still
        // lets the ISIS3 label machinery run on arbitrary parsed metadata.
        int nBands = poSrcDS->GetRasterCount();
        int nXSize = poSrcDS->GetRasterXSize();
        int nYSize = poSrcDS->GetRasterYSize();

        const long long nPixels =
            (long long)nBands * (long long)nXSize * (long long)nYSize;

        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            nPixels > 0 && nPixels <= 1000000 )
        {
            // DIVERGE: drive the SAME parsed state into the ISIS3 WRITE path,
            // which forces ISIS3Dataset::BuildLabel() and the CPLJsonObject
            // insert/operator[]/add/operator= chain -- a different entry into
            // the crashing region than the generic translate/open path.
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != NULL )
            {
                // Feed source metadata that BuildLabel() will consume: this
                // exercises the JSON object construction from attribute data.
                const char* apszOptions[] = { NULL };

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3,
                    "/vsimem/out.lbl",
                    hSrcDS,
                    FALSE,
                    const_cast<char**>(apszOptions),
                    NULL,
                    NULL );

                if( hOutDS != NULL )
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // ---- metamorphic oracle ----
                    // A correct CreateCopy MUST preserve raster geometry.
                    int oXSize = poOutDS->GetRasterXSize();
                    int oYSize = poOutDS->GetRasterYSize();
                    int oBands = poOutDS->GetRasterCount();

                    if( oXSize != nXSize )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_copy_xsize] out XSize %d != src %d\n",
                            oXSize, nXSize);
                        std::abort();
                    }
                    if( oYSize != nYSize )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_copy_ysize] out YSize %d != src %d\n",
                            oYSize, nYSize);
                        std::abort();
                    }
                    if( oBands != nBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_copy_bands] out bands %d != src %d\n",
                            oBands, nBands);
                        std::abort();
                    }

                    GDALClose(hOutDS);

                    // Re-open the freshly written ISIS3 label: this walks the
                    // label PARSE path (reading the JSON we just built), a
                    // second distinct entry into the CPLJsonObject region.
                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                    if( hReopen != NULL )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        // Round-trip geometry must survive a write+read cycle.
                        if( poRe->GetRasterXSize() != nXSize ||
                            poRe->GetRasterYSize() != nYSize )
                        {
                            fprintf(stderr,
                                "[oracle:isis3_roundtrip_geom] "
                                "reopen %dx%d != src %dx%d\n",
                                poRe->GetRasterXSize(),
                                poRe->GetRasterYSize(),
                                nXSize, nYSize);
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");

    return 0;
}