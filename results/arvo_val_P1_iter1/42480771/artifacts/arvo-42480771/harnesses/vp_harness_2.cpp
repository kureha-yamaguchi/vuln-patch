/******************************************************************************
 * GRIB sibling-bug harness.
 *
 * Root cause (from the crash report): gbits() in the g2clib GRIB2 unpacker
 * reads `nbyte` bits per data value out of the Section 7 packed stream
 * (cpack) for `ndpts` iterations, with ZERO validation that the bit span
 * (ndpts * nbits) actually fits inside the bytes that ReadGrib2Record
 * allocated for the message (degrib2.cpp:916). simunpack() simply forwards
 * idrstmpl[3] (nbits) and ndpts straight into gbits(), which happily walks
 * off the end of the heap buffer -> heap-buffer-overflow READ.
 *
 * The SAME trust-the-header-fields-blindly flaw lives all over this call
 * graph: comunpack(), specunpack(), jpcunpack(), pngunpack(), the various
 * g2_unpackN() section parsers all derive counts/offsets from attacker
 * controlled template fields and feed gbits()/gbit() with them.
 *
 * To probe siblings we must drive the real public GDAL API (GDALOpenEx /
 * GDALOpen) at a GRIB2 blob, exactly the way the reference OGR harness feeds
 * (data,size) into the library through /vsimem, so that the recorded PoC
 * stays a valid seed. We additionally force the GRIB raster driver, exercise
 * the rasterband read path (ReadGribData -> ReadGrib2Record -> g2_getfld ->
 * g2_unpack7 -> simunpack/comunpack -> gbits) by actually reading blocks,
 * and re-enter repeatedly across subgrids / bands -- paths the generic OGR
 * target never takes.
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

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep units normalization on the default path (exercises CPLTestBool
    // branch in ReadGribData), but make sure errors never abort us.
    CPLSetConfigOption("CPL_DEBUG", "OFF");
    GDALAllRegister();
    return 0;
}

// Read every raster band and tile of a dataset. This is what forces the
// g2clib unpack path (g2_getfld -> g2_unpack7 -> simunpack/comunpack ->
// gbits) to actually run over the fuzzed packed-data section, rather than
// just parsing the inventory.
static void ExerciseDataset(GDALDatasetH hDS)
{
    if (hDS == nullptr)
        return;

    const int nBands = GDALGetRasterCount(hDS);
    const int nXSize = GDALGetRasterXSize(hDS);
    const int nYSize = GDALGetRasterYSize(hDS);

    // Guard against absurd geometry that would make us allocate forever;
    // the library itself already rejected truly insane sizes before we got
    // a dataset handle, but stay conservative.
    if (nXSize <= 0 || nYSize <= 0)
        return;

    // Cap total band iterations to keep each run bounded.
    const int nBandsToRead = (nBands > 8) ? 8 : nBands;

    for (int b = 1; b <= nBandsToRead; ++b)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
        if (hBand == nullptr)
            continue;

        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
        if (nBlockXSize <= 0 || nBlockYSize <= 0)
            continue;

        const int nXBlocks = (nXSize + nBlockXSize - 1) / nBlockXSize;
        const int nYBlocks = (nYSize + nBlockYSize - 1) / nBlockYSize;

        // Allocate one block worth; bail if it looks pathological.
        const size_t nPixels =
            static_cast<size_t>(nBlockXSize) * static_cast<size_t>(nBlockYSize);
        if (nPixels == 0 || nPixels > (64u * 1024u * 1024u))
            continue;

        void *pBlock = VSIMalloc(nPixels * sizeof(double));
        if (pBlock == nullptr)
            continue;

        // Read a bounded number of blocks so a huge grid does not loop long,
        // but at least the first block -- that is the one that triggers the
        // simunpack/gbits walk over the packed Section 7 stream.
        int nBlocksRead = 0;
        for (int by = 0; by < nYBlocks && nBlocksRead < 16; ++by)
        {
            for (int bx = 0; bx < nXBlocks && nBlocksRead < 16; ++bx)
            {
                GDALReadBlock(hBand, bx, by, pBlock);
                ++nBlocksRead;
            }
        }

        // Also drive the generic RasterIO path (a different route into
        // LoadData -> ReadGribData) over a small window.
        const int nWinX = (nXSize < 32) ? nXSize : 32;
        const int nWinY = (nYSize < 32) ? nYSize : 32;
        GDALRasterIO(hBand, GF_Read, 0, 0, nWinX, nWinY,
                     pBlock, nWinX, nWinY, GDT_Float64, 0, 0);

        VSIFree(pBlock);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (10u * 1024u * 1024u))
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Same bytes-to-API mapping as the reference harness: hand the raw
    // (data,size) to the library through an in-memory file with FALSE so the
    // buffer is not copied/owned. This keeps the recorded 179-byte GRIB PoC
    // a valid seed.
    const char *pszFilename = "/vsimem/grib_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    // Constrain the probe to drivers that actually route into the vulnerable
    // g2clib code, so mutations stay on-target instead of wandering into
    // unrelated format parsers.
    const char *const apszAllowed[] = {"GRIB", nullptr};

    // Path A: raster open via GDALOpenEx (GRIBDataset::Open ->
    // GRIBRasterBand::ReadGribData -> ReadGrib2Record -> g2_getfld -> ...).
    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        ExerciseDataset(hDS);
        GDALClose(hDS);
    }

    // Path B: re-open with the generic GDALOpen (lets any kind of dataset
    // bind, re-entering the same decode state through a different flag set --
    // catches re-entrancy / subgrid-cursor siblings in unpk_g2ncep's static
    // state across repeated g2_getfld calls).
    GDALDatasetH hDS2 = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS2 != nullptr)
    {
        ExerciseDataset(hDS2);
        GDALClose(hDS2);
    }

    VSIUnlink(pszFilename);
    CPLPopErrorHandler();
    return 0;
}