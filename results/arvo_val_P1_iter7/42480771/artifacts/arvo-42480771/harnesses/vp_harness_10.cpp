#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/grib_h8_test"
#endif

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Need at least the GRIB magic for the driver to accept the file.
    if (size < 16)
        return 0;

    EnsureInit();

    // Anchor: pass the fuzz bytes verbatim as the GRIB2 message, exactly as
    // the reference harness feeds the file through a memory buffer. The
    // recorded PoC begins with "GRIB" and remains a valid seed because we do
    // not re-encode any of it. The controlling fields (Section 3 ndpts,
    // Section 5 nbits/idrsnum, Section 7 length) are all owned by the fuzzer.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open-time read exercises band 1 (the PoC's own site, needed to anchor).
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER, nullptr,
                                  nullptr, nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);

        // NEW ROUTE (H8): drive per-band / per-block reads. For GRIB,
        // GRIBRasterBand::IReadBlock -> LoadData -> ReadGribData ->
        // ReadGrib2Record decodes the subgrid for THAT band. Band 1 was
        // already decoded at Open time; bands 2..N (later subgrids) go
        // through LoadData, which no accepted harness reaches. If the fix
        // only guarded the Open-time first-band decode, the same unchecked
        // gbits path is reached here for later subgrids.
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if (nBXSize <= 0 || nBYSize <= 0)
                continue;

            // Cap total work so the fuzzer stays fast; still forces a
            // genuine block decode through LoadData.
            const double nPixels =
                static_cast<double>(nBXSize) * static_cast<double>(nBYSize);
            if (nPixels <= 0 || nPixels > (4.0 * 1024 * 1024))
                continue;

            void *pBlock = VSIMalloc(static_cast<size_t>(nBXSize) *
                                     static_cast<size_t>(nBYSize) *
                                     sizeof(double));
            if (pBlock == nullptr)
                continue;

            // Read block (0,0) of this band; this is the LoadData path.
            GDALReadBlock(hBand, 0, 0, pBlock);

            // Also drive a scanline RasterIO as a second route into the same
            // decode, in case block read short-circuits for some band shapes.
            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                static_cast<double>(nXSize) <= nPixels)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             pBlock, nXSize, 1, GDT_Float64, 0, 0);
            }

            VSIFree(pBlock);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}