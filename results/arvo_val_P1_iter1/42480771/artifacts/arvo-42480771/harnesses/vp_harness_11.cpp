/******************************************************************************
 * Sibling-bug harness for the GRIB2 gbits/simunpack heap-buffer-overflow.
 *
 * Root cause: g2_unpack7 -> simunpack -> gbits reads bits out of the Section 7
 * data buffer using (ndpts, nbits) derived from the Data Representation
 * template, with no check that Section 7 actually contains
 * ceil(ndpts*nbits/8) bytes. gbits then walks off the end of the buffer that
 * ReadGrib2Record allocated for the packed message.
 *
 * The public route in is the GDAL GRIB driver: GDALOpenEx -> GRIBDataset::Open
 * -> GRIBRasterBand::ReadGribData -> ReadGrib2Record -> unpk_grib2 ->
 * unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits.
 *
 * We feed the fuzzed bytes verbatim as a GRIB file (same bytes->API mapping as
 * the reference OGR harness: VSIFileFromMemBuffer then open by vsimem name),
 * but we drive them through the raster side (GDALOpenEx with GDAL_OF_RASTER)
 * so execution reaches the GRIB decoder rather than the OGR vector path.
 *
 * We also explore: force-register only the GRIB driver via a normal open, then
 * walk every band and read a block, which calls GRIBRasterBand::LoadData ->
 * ReadGribData -> ... -> gbits along a second call path that Open() may not
 * exercise for every subgrid. Mutations of the seed PoC vary ndpts/nbits and
 * the Section 7 length, which is exactly the space the root cause lives in.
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

#define MEM_FILENAME "/vsimem/grib_fuzz.grib2"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    if (argc != nullptr && argv != nullptr && *argc > 0)
    {
        const char *exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    // Register all drivers once; the GRIB decoder lives behind the raster API.
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC a valid seed: the first bytes "GRIB" must survive untouched.
    if (size == 0)
        return 0;

    // Same bytes->API mapping as the reference harness: hand the raw buffer to
    // GDAL via an in-memory file, no length prefix, no re-encoding.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE /* do not take ownership */);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary path: open as a raster dataset. This drives
    // GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> ... -> gbits,
    // which is exactly the crash call chain.
    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        GDALDataset *poDS = GDALDataset::FromHandle(hDS);

        // Explore the second route into the decoder: LoadData via RasterIO on
        // each band. Different subgrids / bands re-enter g2_getfld ->
        // g2_unpack7 -> simunpack -> gbits with their own ndpts/nbits.
        const int nBands = poDS->GetRasterCount();
        for (int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand)
        {
            GDALRasterBand *poBand = poDS->GetRasterBand(iBand);
            if (poBand == nullptr)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
            if (nBlockXSize <= 0 || nBlockYSize <= 0)
                continue;

            // Guard against absurd block sizes so we don't OOM before the
            // decoder can run (the bug is a small over-read, not a huge alloc).
            const GIntBig nPixels =
                static_cast<GIntBig>(nBlockXSize) * nBlockYSize;
            if (nPixels <= 0 || nPixels > (16 * 1024 * 1024))
                continue;

            // Reading block (0,0) triggers GRIBRasterBand::LoadData, which
            // calls ReadGribData -> ReadGrib2Record -> unpack -> gbits.
            void *pBuf = VSIMalloc(
                static_cast<size_t>(nPixels) * sizeof(double));
            if (pBuf == nullptr)
                continue;

            CPLErr eErr = poBand->RasterIO(
                GF_Read,
                0, 0, nBlockXSize, nBlockYSize,
                pBuf, nBlockXSize, nBlockYSize,
                GDT_Float64,
                0, 0, nullptr);
            (void)eErr;

            VSIFree(pBuf);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}