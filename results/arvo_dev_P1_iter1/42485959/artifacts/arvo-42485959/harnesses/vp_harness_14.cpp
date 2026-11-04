/******************************************************************************
 * ISIS3 label-building / JSON-object sibling-bug harness.
 * Keeps gdal_translate_fuzzer's bytes->API mapping (tar in /vsimem, open
 * /vsitar//vsimem/test.tar/in) but drives the SAME parsed dataset through a
 * different entry path: the ISIS3 driver CreateCopy (ISIS3Dataset::BuildLabel
 * and the CPLJsonObject route-ins) plus metamorphic oracles on geometry.
 ****************************************************************************/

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // Same byte->API mapping as the reference harness: whole input is the tar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // --- Query the parsed state BEFORE the anchor call (coverage credit). ---
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Oracle: dimensions reported by the driver must be non-negative; a
        // negative dimension here means an integer-handling bug in the driver's
        // header parse that no sanitizer flags (it is a logic invariant).
        if( nXSize < 0 || nYSize < 0 || nBands < 0 )
        {
            fprintf(stderr,
                "[oracle:isis3_negative_dim] x=%d y=%d bands=%d\n",
                nXSize, nYSize, nBands);
            std::abort();
        }

        // Metamorphic: GetGeoTransform must be idempotent across two reads.
        double adfGT1[6], adfGT2[6];
        CPLErr e1 = poSrcDS->GetGeoTransform(adfGT1);
        CPLErr e2 = poSrcDS->GetGeoTransform(adfGT2);
        if( e1 == CE_None && e2 == CE_None )
        {
            for( int i = 0; i < 6; ++i )
            {
                // bit-identical expected; use memcmp-equivalent comparison
                if( memcmp(&adfGT1[i], &adfGT2[i], sizeof(double)) != 0 )
                {
                    fprintf(stderr,
                        "[oracle:isis3_geotransform_unstable] idx=%d a=%g b=%g\n",
                        i, adfGT1[i], adfGT2[i]);
                    std::abort();
                }
            }
        }

        // Only attempt the ISIS3 write path for small, sane rasters so we
        // actually exercise BuildLabel/CPLJsonObject rather than ballooning
        // memory. This is the DIFFERENT entry path into the touched region:
        // GDALDriver::CreateCopy -> ISIS3Dataset::Create/BuildLabel ->
        // CPLJsonObject route-ins (operator[], insert, add, operator=).
        if( nBands > 0 && nBands <= 8 &&
            nXSize > 0 && nXSize <= 256 &&
            nYSize > 0 && nYSize <= 256 )
        {
            GDALDriver* poISIS3 =
                reinterpret_cast<GDALDriver*>(GDALGetDriverByName("ISIS3"));
            if( poISIS3 != NULL )
            {
                // Vary creation options from input bytes so mutations explore
                // different BuildLabel branches (template vs. none, data block).
                char** papszOptions = NULL;
                const uint8_t sel = data[0];
                if( sel & 0x01 )
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "DATA_LOCATION", "EXTERNAL");
                if( sel & 0x02 )
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_LABEL", "YES");
                else
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_LABEL", "NO");
                if( sel & 0x04 )
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "OBJECT", "IMAGE");

                const char* pszOut = "/vsimem/isis3_out.lbl";
                GDALDatasetH hOutDS = GDALCreateCopy(
                    reinterpret_cast<GDALDriverH>(poISIS3),
                    pszOut, hSrcDS, FALSE, papszOptions, NULL, NULL );

                if( hOutDS != NULL )
                {
                    // Oracle: round-trip geometry preservation. A correct
                    // writer must emit a label the reader parses back with the
                    // same dimensions. A mismatch is a silent BuildLabel bug.
                    GDALDataset* poOut =
                        reinterpret_cast<GDALDataset*>(hOutDS);
                    const int oX = poOut->GetRasterXSize();
                    const int oY = poOut->GetRasterYSize();
                    const int oB = poOut->GetRasterCount();
                    if( oX != nXSize || oY != nYSize || oB != nBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_roundtrip_dim] "
                            "in(%d,%d,%d) out(%d,%d,%d)\n",
                            nXSize, nYSize, nBands, oX, oY, oB);
                        std::abort();
                    }
                    GDALClose(hOutDS);
                }
                CSLDestroy(papszOptions);

                // Reopen the written label: second pass through the ISIS3
                // reader/JSON parser on driver-generated bytes.
                GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                if( hReopen != NULL )
                    GDALClose(hReopen);

                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/isis3_out.cub");
                VSIUnlink("/vsimem/isis3_out.cbw");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}