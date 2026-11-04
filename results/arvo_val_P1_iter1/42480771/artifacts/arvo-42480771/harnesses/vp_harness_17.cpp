/******************************************************************************
 * GRIB2 decode sibling-bug harness.
 *
 * Root cause under analysis: g2clib's gbits() / simunpack() trust ndpts and
 * the DRS template's nbits field without validating them against the actual
 * number of packed bytes available in Section 7. simunpack() allocates
 * ifld[ndpts] and then gbits() walks cpack reading ceil(ndpts*nbits/8) bytes,
 * which can run past the end of the heap buffer that ReadGrib2Record allocated
 * (degrib2.cpp:916) for the GRIB message. The PoC is a short GRIB2 message
 * whose declared grid-point count / bit-width cause this read overrun.
 *
 * We drive the GRIB driver through the public GDAL raster open API, which is
 * the only route into GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
 * unpk_grib2 -> ... -> g2_unpack7 -> simunpack -> gbits. We keep the
 * reference harness's bytes-to-API mapping: the raw (data,size) bytes become
 * the file contents via an in-memory VSI file, which is handed to the opener
 * unchanged (no length prefix, no re-encoding).
 *
 * Exploration around the anchor: in addition to GDALOpenEx we poke the opened
 * dataset's raster bands (RasterIO / block reads), which re-enters the GRIB
 * unpack path (GRIBRasterBand::LoadData -> ReadGribData) along a different
 * call edge than the one the PoC originally crashed on.
 ******************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"
#include "gdal_priv.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

static bool g_bRegistered = false;

extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep units normalization on the default path; the GRIB unpack code runs
    // regardless of this setting.
    return 0;
}

static const char *const kMemFilename = "/vsimem/grib_fuzz.grib2";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_bRegistered)
    {
        GDALAllRegister();
        g_bRegistered = true;
    }

    // Anchor mapping: hand the raw fuzz bytes to the library verbatim as the
    // contents of a file the GRIB driver will open. No re-encoding; the PoC is
    // a complete GRIB2 message starting with "GRIB".
    VSILFILE *fp = VSIFileFromMemBuffer(
        kMemFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE /* do not take ownership */);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutated inputs don't wander off into
    // unrelated format openers; this keeps the fuzzer focused on the GRIB
    // unpack call graph that owns the root cause.
    const char *const apszAllowed[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        kMemFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowed,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        // Explore: re-enter the unpack path through band reads. GRIBDataset
        // defers full data unpacking to GRIBRasterBand::LoadData, which calls
        // ReadGribData -> ReadGrib2Record -> ... -> simunpack/gbits along a
        // different edge than the band-1 pre-read done during Open().
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);

            // Guard against absurd dimensions so we don't OOM before the
            // genuine overflow has a chance to fire inside the unpacker.
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            if ((int64_t)nXSize * nYSize > 1 << 22)
                continue;

            // Read a single pixel: this is enough to force block/data load
            // which triggers the GRIB2 Section 7 unpack.
            double dfVal = 0.0;
            GDALRasterIO(hBand, GF_Read,
                         0, 0, 1, 1,
                         &dfVal, 1, 1,
                         GDT_Float64, 0, 0);

            // Also attempt a direct block read, which exercises a slightly
            // different internal path (ReadBlock vs RasterIO) into LoadData.
            if (nBlockXSize > 0 && nBlockYSize > 0 &&
                (int64_t)nBlockXSize * nBlockYSize <= (1 << 22))
            {
                void *pBlock =
                    VSI_MALLOC_VERBOSE((size_t)nBlockXSize *
                                       (size_t)nBlockYSize *
                                       sizeof(double));
                if (pBlock != nullptr)
                {
                    // Use the C++ API to read the raw first block.
                    GDALRasterBand *poBand =
                        GDALRasterBand::FromHandle(hBand);
                    poBand->ReadBlock(0, 0, pBlock);
                    VSIFree(pBlock);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(kMemFilename);

    return 0;
}