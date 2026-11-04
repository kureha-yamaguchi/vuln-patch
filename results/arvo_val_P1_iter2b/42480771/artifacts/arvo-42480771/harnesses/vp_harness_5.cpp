/******************************************************************************
 * GRIB2 variant-analysis fuzz harness.
 *
 * Root cause under study: g2clib gbits()/simunpack()/g2_unpack7() trust the
 * packed-data section length and the number of data points (ndpts) implied by
 * the grid/data-representation templates. simunpack() allocates ifld[ndpts]
 * and calls gbits(cpack, ifld, 0, nbits, 0, ndpts), reading nbits*ndpts bits
 * from cpack without ever bounding that against the actual number of bytes
 * present in section 7 (the lensec that was allocated in ReadGrib2Record).
 * When nbits/ndpts are large relative to the real packed buffer, gbits reads
 * past the end of the allocation -> heap-buffer-overflow READ in gbits.
 *
 * ROUTE: drive bytes into GRIBDataset::Open via GDALOpenEx (anchor, same as
 * the reference harness turns bytes into a /vsimem file), but then diverge:
 * instead of the generic OGR open loop, we force a raster open of the GRIB
 * driver and exercise the raster band read path (GDALGetRasterBand +
 * GDALRasterIO / GDALReadBlock), which pushes decoding through
 * GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record -> g2_getfld
 * -> g2_unpack7 -> simunpack -> gbits again, i.e. the same region reached a
 * second way (via LoadData, an uncovered route-in).
 ****************************************************************************/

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

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/gribtest.grib2"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC bytes-to-API mapping identical to the reference harness:
    // write the raw input to a /vsimem file, then open it. No re-encoding.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutated inputs keep heading into the
    // region of interest instead of being swallowed by other drivers.
    const char* const apszAllowed[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            // Route through the block/decoder path (LoadData). Read one
            // block to force the GRIB2 section-7 unpack chain.
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBX > 0 && nBY > 0 &&
                nBX < 100000000 && nBY < 100000000 &&
                (double)nBX * (double)nBY < 64.0 * 1024 * 1024)
            {
                void* pBlock = VSIMalloc3(nBX, nBY, sizeof(double));
                if (pBlock != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0,
                                 nBX < nXSize ? nBX : nXSize,
                                 nBY < nYSize ? nBY : nYSize,
                                 pBlock,
                                 nBX < nXSize ? nBX : nXSize,
                                 nBY < nYSize ? nBY : nYSize,
                                 GDT_Float64, 0, 0);
                    VSIFree(pBlock);
                }
            }

            // Also exercise a tiny windowed read (different buffer sizing
            // than a full-block read) to vary how much decoded data is
            // requested through the same chain.
            if (nXSize > 0 && nYSize > 0)
            {
                double adfTiny[4] = {0, 0, 0, 0};
                GDALRasterIO(hBand, GF_Read, 0, 0,
                             nXSize > 2 ? 2 : nXSize,
                             nYSize > 2 ? 2 : nYSize,
                             adfTiny,
                             nXSize > 2 ? 2 : nXSize,
                             nYSize > 2 ? 2 : nYSize,
                             GDT_Float64, 0, 0);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}