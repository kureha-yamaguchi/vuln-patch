#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static bool g_registered = false;

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

// Same bytes-to-API mapping as the reference harness: the full (data,size)
// buffer becomes the in-memory file that the GRIB driver parses. No length
// prefix, no re-encoding -- the recorded PoC stays a valid seed.
//
// New route: instead of only opening the dataset (GRIBDataset::Open ->
// ReadGribData, which the accepted harness already covers), we force actual
// raster block reads through the bands. GRIBRasterBand::LoadData() is the
// OTHER caller of GRIBRasterBand::ReadGribData() in the call graph, and it is
// reached only when a band is read via RasterIO / ReadBlock -- never by a
// plain Open. That drives the same section-7 bytes into ReadGrib2Record ->
// g2_getfld -> g2_unpack7 -> simunpack -> gbits along the band-read path,
// including the subgNum / non-zero message-offset variants that Open() does
// not exercise for the first band.

static const char* kMemFile = "/vsimem/grib_loaddata_test.grib2";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16)
        return 0;

    if (!g_registered)
    {
        GDALAllRegister();
        g_registered = true;
    }

    // Write the raw fuzz input into an in-memory file, exactly as the
    // reference harness turns bytes into the thing the API opens.
    VSILFILE* fp = VSIFileFromMemBuffer(
        kMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutated inputs stay on-route.
    const char* const apszAllowed[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(kMemFile, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Only attempt reads for sane-ish dimensions; this is the NEW route:
        // RasterIO drives GRIBRasterBand::LoadData -> ReadGribData ->
        // ReadGrib2Record -> ... -> simunpack -> gbits, with per-band
        // subgNum handling that Open() does not perform for later bands.
        if (nBands > 0 && nXSize > 0 && nYSize > 0 &&
            nXSize <= 1024 * 1024 && nYSize <= 1024 * 1024)
        {
            // Cap how much we actually pull to keep the read bounded while
            // still forcing at least one full block/scanline decode per band.
            int nReadX = nXSize;
            int nReadY = nYSize;
            if ((long long)nReadX * nReadY > 1LL << 20)
            {
                nReadX = (nReadX > 64) ? 64 : nReadX;
                nReadY = (nReadY > 64) ? 64 : nReadY;
            }

            const size_t nPixels = (size_t)nReadX * (size_t)nReadY;
            double* padfScan =
                static_cast<double*>(VSIMalloc3(sizeof(double), nReadX, nReadY));

            // Iterate every band: each band maps to a distinct subgNum /
            // message offset, exercising the start!=0 and subgNum>0 paths
            // into ReadGrib2Record that the first-band Open() path skips.
            for (int iBand = 1; iBand <= nBands; ++iBand)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                if (padfScan != nullptr && nPixels > 0)
                {
                    // Full-window RasterIO -> triggers LoadData() for this band.
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0, nReadX, nReadY,
                                 padfScan, nReadX, nReadY,
                                 GDT_Float64, 0, 0);
                }

                // Also force a native block read, a different entry into
                // LoadData() (block-aligned decode path).
                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
                if (nBlockXSize > 0 && nBlockYSize > 0 &&
                    (long long)nBlockXSize * nBlockYSize <= (1LL << 20))
                {
                    GDALRasterBlockH hBlock = GDALReadBlock(hBand, 0, 0);
                    (void)hBlock;
                }
            }

            VSIFree(padfScan);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(kMemFile);
    return 0;
}