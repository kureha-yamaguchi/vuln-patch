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

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static const char* kMemFile = "/vsimem/grib_raster_fuzz.grib2";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // The GRIB SECT0 header needs at least "GRIB" + a few bytes to be parsed.
    // Keep the PoC bytes-to-API mapping intact: the raw (data,size) buffer is
    // handed to the file abstraction unchanged, so the recorded 179-byte PoC
    // stays a valid seed.
    if (size < 8)
        return 0;

    GDALAllRegister();

    // Put the fuzzed bytes into an in-memory file, exactly as-is.
    VSILFILE* fp = VSIFileFromMemBuffer(
        kMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // NEW ROUTE: open the GRIB file explicitly as a raster dataset through the
    // GDAL C raster API with the GRIB driver allowed only, then drive raster
    // reads. This reaches GRIBDataset::Open -> GRIBRasterBand::LoadData ->
    // ReadGribData -> ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack
    // -> gbits, but via the band-level LoadData/RasterIO path that the generic
    // OGR vector harness never exercises.
    const char* const apszAllowed[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(
        kMemFile,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowed,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Only attempt reads for sane raster geometries; a correct GRIB decode
        // should either reject the file or give coherent dimensions.
        if (nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < 16 * 1024 * 1024)
        {
            for (int iBand = 1; iBand <= nBands; ++iBand)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                int nBlockXSize = 0;
                int nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

                // Read a modest window; this forces GRIBRasterBand::LoadData
                // to decode the data section, driving the gbits region.
                const int nReadX = (nXSize < 64) ? nXSize : 64;
                const int nReadY = (nYSize < 64) ? nYSize : 64;

                double* pafScan = static_cast<double*>(
                    VSIMalloc(static_cast<size_t>(nReadX) *
                              static_cast<size_t>(nReadY) * sizeof(double)));
                if (pafScan != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0, nReadX, nReadY,
                                 pafScan, nReadX, nReadY,
                                 GDT_Float64, 0, 0);
                    VSIFree(pafScan);
                }

                // Also exercise a block-level read on the first band, another
                // path into the decoder.
                if (iBand == 1 && nBlockXSize > 0 && nBlockYSize > 0 &&
                    static_cast<GIntBig>(nBlockXSize) * nBlockYSize <
                        16 * 1024 * 1024)
                {
                    double* pafBlock = static_cast<double*>(
                        VSIMalloc(static_cast<size_t>(nBlockXSize) *
                                  static_cast<size_t>(nBlockYSize) *
                                  sizeof(double)));
                    if (pafBlock != nullptr)
                    {
                        GDALReadBlock(hBand, 0, 0, pafBlock);
                        VSIFree(pafBlock);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(kMemFile);

    return 0;
}