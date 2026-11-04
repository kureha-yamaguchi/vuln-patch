#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#define MEM_FILENAME "/vsimem/grib_shared_test.grb"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

static void ExerciseDataset(GDALDatasetH hDS)
{
    // Dataset-level metadata (GRIB inventory derived strings).
    char** papszMD = GDALGetMetadata(hDS, NULL);
    (void)CSLCount(papszMD);
    (void)GDALGetProjectionRef(hDS);
    double adfGT[6];
    (void)GDALGetGeoTransform(hDS, adfGT);

    const int nBands = GDALGetRasterCount(hDS);
    const int nX = GDALGetRasterXSize(hDS);
    const int nY = GDALGetRasterYSize(hDS);
    const bool bSmall = nX > 0 && nY > 0 &&
                        static_cast<GIntBig>(nX) * nY <= 4 * 1024 * 1024;
    for (int i = 1; i <= nBands && i <= 16; i++)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if (!hBand)
            continue;
        // Per-band metadata triggers per-message parsing of later GRIB records.
        char** papszBandMD = GDALGetMetadata(hBand, NULL);
        (void)CSLCount(papszBandMD);
        (void)GDALGetDescription(hBand);
        int bHasNoData = FALSE;
        (void)GDALGetRasterNoDataValue(hBand, &bHasNoData);
        (void)GDALGetOverviewCount(hBand);
        if (bSmall)
        {
            // Forces LoadData -> ReadGribData -> ReadGrib2Record -> unpack
            // for bands other than the first one.
            double adfMinMax[2];
            GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    VSIFCloseL(fp);

    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Vary the unit normalisation path inside ReadGribData without
    // consuming any input bytes (keeps the PoC mapping intact).
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", (len & 1) ? "NO" : "YES");

    // New route 1: driver identification pass.
    GDALDriverH hIdent = GDALIdentifyDriver(MEM_FILENAME, NULL);
    if (hIdent)
        (void)GDALGetDriverShortName(hIdent);

    // New route 2: shared open (GDALOpenShared -> GDALOpenEx with
    // GDAL_OF_SHARED) into GRIBDataset::Open -> ReadGribData -> ... -> gbits.
    GDALDatasetH hDS = GDALOpenShared(MEM_FILENAME, GA_ReadOnly);
    int nX1 = -1, nY1 = -1, nB1 = -1;
    if (hDS)
    {
        nX1 = GDALGetRasterXSize(hDS);
        nY1 = GDALGetRasterYSize(hDS);
        nB1 = GDALGetRasterCount(hDS);
        char** papszFiles = GDALGetFileList(hDS);
        CSLDestroy(papszFiles);
        ExerciseDataset(hDS);
    }

    // Re-entrant, non-shared open restricted to the GRIB driver, with the
    // opposite unit normalisation setting.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", (len & 1) ? "YES" : "NO");
    const char* const apszAllowed[] = { "GRIB", NULL };
    GDALDatasetH hDS2 = GDALOpenEx(MEM_FILENAME,
                                   GDAL_OF_RASTER | GDAL_OF_READONLY,
                                   apszAllowed, NULL, NULL);
    if (hDS2)
    {
        if (hDS)
        {
            const int nX2 = GDALGetRasterXSize(hDS2);
            const int nY2 = GDALGetRasterYSize(hDS2);
            const int nB2 = GDALGetRasterCount(hDS2);
            if (nX1 != nX2 || nY1 != nY2 || nB1 != nB2)
            {
                fprintf(stderr,
                        "[oracle:grib-reopen-dims] first open %dx%dx%d, "
                        "second open %dx%dx%d\n",
                        nX1, nY1, nB1, nX2, nY2, nB2);
                std::abort();
            }
        }
        ExerciseDataset(hDS2);
        GDALClose(hDS2);
    }

    if (hDS)
        GDALClose(hDS);

    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", NULL);
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}