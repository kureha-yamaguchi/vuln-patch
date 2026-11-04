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
    // Keep things bounded.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Pull a few config-ish knobs from the leading bytes, but keep the PoC's
// bytes-to-API mapping intact: the whole (data,size) buffer is the in-memory
// tar, exactly like the reference harness.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size < 8 )
        return 0;

    // Same mapping as the reference harness: the fuzz buffer IS the tar file.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the "in" member of the tar, like the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != NULL )
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

            // Bound output raster size so CreateCopy doesn't allocate huge
            // buffers; BuildLabel runs regardless of pixel work.
            const int nXSize = poSrcDS->GetRasterXSize();
            const int nYSize = poSrcDS->GetRasterYSize();
            const int nBands = poSrcDS->GetRasterCount();

            vsi_l_offset nPixels =
                static_cast<vsi_l_offset>(nXSize) * nYSize;

            if( nXSize > 0 && nYSize > 0 && nBands > 0 &&
                nPixels <= 1000000 && nBands <= 16 )
            {
                // Carve a couple of ISIS3 creation options from the leading
                // bytes so the fuzzer can steer BuildLabel's label-building
                // branches (comment handling, data location, etc.), which is
                // where the CPLJsonObject insert/operator[]/operator= and
                // BuildLabel call paths actually execute.
                const uint8_t sel = data[0];

                char** papszOpts = NULL;

                // DATA_LOCATION: EXTERNAL/GDAL/LABEL exercise different label
                // record construction paths through CPLJsonObject.
                switch( sel & 0x03 )
                {
                    case 0:
                        papszOpts = CSLSetNameValue(papszOpts,
                                                    "DATA_LOCATION", "LABEL");
                        break;
                    case 1:
                        papszOpts = CSLSetNameValue(papszOpts,
                                                    "DATA_LOCATION", "EXTERNAL");
                        break;
                    case 2:
                        papszOpts = CSLSetNameValue(papszOpts,
                                                    "DATA_LOCATION", "GDAL");
                        break;
                    default:
                        break;
                }

                if( data[1] & 0x01 )
                    papszOpts = CSLSetNameValue(papszOpts,
                                                "USE_SRC_MAPPING", "YES");
                if( data[1] & 0x02 )
                    papszOpts = CSLSetNameValue(papszOpts,
                                                "USE_SRC_HISTORY", "YES");
                if( data[1] & 0x04 )
                    papszOpts = CSLSetNameValue(papszOpts,
                                                "ADD_GDAL_HISTORY", "YES");
                if( data[1] & 0x08 )
                    papszOpts = CSLSetNameValue(papszOpts,
                                                "FORCE_360", "YES");
                if( data[1] & 0x10 )
                    papszOpts = CSLSetNameValue(papszOpts,
                                                "WRITE_BOUNDING_DEGREES", "YES");

                // First CreateCopy: this drives ISIS3Dataset::BuildLabel(),
                // which constructs/assigns many CPLJsonObject instances --
                // the uncovered route-in into the crash region.
                const char* pszOut1 = "/vsimem/out1.lbl";
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut1, hSrcDS,
                    FALSE /*bStrict*/, papszOpts,
                    NULL, NULL );

                if( hOutDS != NULL )
                {
                    GDALClose(hOutDS);

                    // Metamorphic / re-entrancy probe: reopen the product we
                    // just wrote and copy it AGAIN. Any correct implementation
                    // must be able to round-trip its own output through
                    // BuildLabel a second time. A crash or divergence here is
                    // a sibling of the original CPLJsonObject fault reached via
                    // a different (self-produced) label state.
                    GDALDatasetH hReopen = GDALOpen(pszOut1, GA_ReadOnly);
                    if( hReopen != NULL )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        // Oracle: geometry must survive the round-trip through
                        // the label builder. No sanitizer checks this.
                        if( poRe->GetRasterXSize() != nXSize ||
                            poRe->GetRasterYSize() != nYSize ||
                            poRe->GetRasterCount() != nBands )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "src=%dx%dx%d reopened=%dx%dx%d\n",
                                nXSize, nYSize, nBands,
                                poRe->GetRasterXSize(),
                                poRe->GetRasterYSize(),
                                poRe->GetRasterCount());
                            std::abort();
                        }

                        const char* pszOut2 = "/vsimem/out2.lbl";
                        GDALDatasetH hOutDS2 = GDALCreateCopy(
                            hISIS3, pszOut2, hReopen,
                            FALSE, papszOpts, NULL, NULL );
                        if( hOutDS2 != NULL )
                            GDALClose(hOutDS2);

                        GDALClose(hReopen);
                        VSIUnlink(pszOut2);
                        VSIUnlink("/vsimem/out2.lbl.aux.xml");
                    }
                }

                CSLDestroy(papszOpts);

                VSIUnlink(pszOut1);
                VSIUnlink("/vsimem/out1.lbl.aux.xml");
                // ISIS3 may emit a separate image/history file; clean any.
                VSIUnlink("/vsimem/out1.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}