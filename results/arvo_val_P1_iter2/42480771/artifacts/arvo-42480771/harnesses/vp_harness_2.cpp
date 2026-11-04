#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

// Drive the same GRIB bit-unpacking region (gbits/simunpack/g2_unpack7) through
// a DIFFERENT route than GRIBDataset::Open's band-1 pre-read: open the dataset
// and then actually read raster blocks for every band via GDALRasterIO. That
// forces GRIBRasterBand::LoadData() -> ReadGribData() -> ReadGrib2Record() ->
// g2_getfld -> g2_unpack7 -> simunpack -> gbits, a per-band read path the
// reference harness never exercises.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: raw bytes become the
    // file content in /vsimem, opened by the GDAL open path. The recorded PoC
    // is therefore a valid seed.
    const char *pszFilename = "/vsimem/grib_fuzz.grb";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so we steer straight into the region.
    const char *const apszAllowed[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszAllowed,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Clamp the read window so we do not request absurd allocations, but
        // still force a real decode of the packed data for each band.
        int nReadX = nXSize;
        int nReadY = nYSize;
        if (nReadX < 0) nReadX = 0;
        if (nReadY < 0) nReadY = 0;
        if (nReadX > 1024) nReadX = 1024;
        if (nReadY > 1024) nReadY = 1024;

        if (nReadX > 0 && nReadY > 0 && nBands > 0)
        {
            const size_t nPixels =
                static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY);
            // Guard against overflow / huge buffers.
            if (nPixels != 0 && nPixels <= (16u * 1024u * 1024u))
            {
                double *pafScan = static_cast<double*>(
                    VSIMalloc(nPixels * sizeof(double)));
                if (pafScan != nullptr)
                {
                    // Iterate over EVERY band. For band 1, GRIBDataset::Open
                    // already pre-read via ReadGribData; here we additionally
                    // reach ReadGribData through GRIBRasterBand::LoadData() ->
                    // IReadBlock, a distinct entry path into the same decode.
                    for (int iBand = 1; iBand <= nBands; ++iBand)
                    {
                        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                        if (hBand == nullptr)
                            continue;

                        // First read: triggers LoadData() decode path.
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadX, nReadY,
                                     pafScan, nReadX, nReadY,
                                     GDT_Float64, 0, 0);

                        // Oracle: re-reading the identical window must produce
                        // identical decoded values. A fix that merely masks the
                        // overflow symptom (e.g. by clamping bit counts or
                        // returning partial garbage non-deterministically)
                        // would violate this metamorphic relation.
                        double *pafScan2 = static_cast<double*>(
                            VSIMalloc(nPixels * sizeof(double)));
                        if (pafScan2 != nullptr)
                        {
                            if (GDALRasterIO(hBand, GF_Read,
                                             0, 0, nReadX, nReadY,
                                             pafScan2, nReadX, nReadY,
                                             GDT_Float64, 0, 0) == CE_None)
                            {
                                for (size_t i = 0; i < nPixels; ++i)
                                {
                                    double a = pafScan[i];
                                    double b = pafScan2[i];
                                    // Treat NaN==NaN as consistent.
                                    bool a_nan = (a != a);
                                    bool b_nan = (b != b);
                                    if (a_nan != b_nan ||
                                        (!a_nan && a != b))
                                    {
                                        fprintf(stderr,
                                            "[oracle:grib_read_determinism] "
                                            "band %d pixel %zu: %g != %g\n",
                                            iBand, i, a, b);
                                        std::abort();
                                    }
                                }
                            }
                            VSIFree(pafScan2);
                        }
                    }
                    VSIFree(pafScan);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFilename);
    return 0;
}