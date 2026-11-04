/******************************************************************************
 * Sibling-bug harness for the GRIB2 gbits/simunpack heap-buffer-overflow.
 *
 * Root cause: the g2clib GRIB2 unpackers (gbits via simunpack/comunpack/...)
 * trust the field geometry (ndpts, nbits, section lengths) parsed out of the
 * message and walk the packed-data buffer (allocated at degrib2.cpp:916) with
 * an index that can run past its end.  The reference OGR fuzzer only drives the
 * generic OGROpen() path and never opens a raster dataset, so it never touches
 * the GRIB driver's GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
 * g2_getfld -> g2_unpack7 -> simunpack -> gbits chain.
 *
 * This harness opens the fuzzed bytes as a *raster* dataset through the public
 * GDAL API (GDALOpenEx), which is what reaches that chain.  It then forces the
 * band data to actually be read (RasterIO / per-band read) so that the
 * unpackers are exercised for every band/subgrid, not just band 1 -- those
 * extra read paths (GRIBRasterBand::LoadData) are additional ways to hit the
 * same out-of-bounds geometry trust.
 *
 * The PoC byte->API mapping is preserved: raw (data,size) are placed verbatim
 * into an in-memory file and handed to the opener, exactly like the reference
 * harness does with VSIFileFromMemBuffer.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

static bool g_bInitialized = false;

static void EnsureInit()
{
    if (!g_bInitialized)
    {
        GDALAllRegister();
        g_bInitialized = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the PoC bytes -> API mapping identical to the reference harness:
    // write the raw fuzz bytes verbatim into an in-memory file, no re-encoding.
    const char *pszFilename = "/vsimem/grib_fuzz.grib2";

    // VSIFileFromMemBuffer takes ownership flag FALSE -> it does not free data.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutations stay on the targeted code path
    // and we deterministically drive GRIBDataset::Open.
    const char *const apszAllowed[] = { "GRIB", nullptr };

    // Open as a raster dataset -> GDALOpenEx -> GRIBDataset::Open ->
    // GRIBRasterBand::ReadGribData -> ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> simunpack / comunpack -> gbits.
    GDALDatasetH hDS = GDALOpenEx(pszFilename,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed,
                                  nullptr,
                                  nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Force the data of each band to actually be unpacked.  Band 1 is
        // already read during Open, but subsequent bands correspond to other
        // subgrids / messages and each exercises the unpacker chain again with
        // its own parsed geometry -- extra siblings of the same root cause.
        if (nXSize > 0 && nYSize > 0 && nBands > 0)
        {
            // Clamp the read window so we don't request an absurd allocation,
            // while still forcing the GRIB unpacker to run for the full grid.
            int nReadX = nXSize;
            int nReadY = nYSize;

            // Read a single pixel from the top-left as well as a strip, to
            // trigger both the block-cache fill (LoadData) and RasterIO paths.
            for (int iBand = 1; iBand <= nBands; ++iBand)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                int nBlockX = 0, nBlockY = 0;
                GDALGetBlockSize(hBand, &nBlockX, &nBlockY);

                // Full-grid read via RasterIO into a bounded buffer. We cap the
                // output buffer dimensions so the allocation stays sane, but
                // the source window covers the whole band -> full unpack.
                int nBufX = nReadX;
                int nBufY = nReadY;
                // Cap total samples to ~4M to avoid OOM-noise.
                const long long kMaxSamples = 4LL * 1024 * 1024;
                while ((long long)nBufX * nBufY > kMaxSamples)
                {
                    if (nBufX > 1) nBufX = (nBufX + 1) / 2;
                    else if (nBufY > 1) nBufY = (nBufY + 1) / 2;
                    else break;
                }

                if ((long long)nBufX * nBufY > 0 &&
                    (long long)nBufX * nBufY <= kMaxSamples)
                {
                    double *pBuf = static_cast<double *>(
                        VSIMalloc3(sizeof(double), nBufX, nBufY));
                    if (pBuf != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadX, nReadY,
                                     pBuf, nBufX, nBufY,
                                     GDT_Float64, 0, 0);
                        VSIFree(pBuf);
                    }
                }

                // Also do a direct single-block read of block (0,0) to hit the
                // GRIBRasterBand::LoadData / ReadGribData route-in path.
                if (nBlockX > 0 && nBlockY > 0 &&
                    (long long)nBlockX * nBlockY <= kMaxSamples)
                {
                    double *pBlk = static_cast<double *>(
                        VSIMalloc3(sizeof(double), nBlockX, nBlockY));
                    if (pBlk != nullptr)
                    {
                        GDALReadBlock(hBand, 0, 0, pBlk);
                        VSIFree(pBlk);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}