/******************************************************************************
 * GRIB2 fuzz harness — drives the GRIB driver's Open path into the degrib18
 * g2clib unpacking routines (gbits / simunpack / g2_unpack7 / g2_getfld /
 * ReadGrib2Record), which no existing OSS-Fuzz target reaches.
 *
 * Root cause under investigation: the g2clib bit-unpacker (gbits) reads
 * `nbyte` bits per data point starting at bit offset 0 of the Section 7
 * payload, for `ndpts` iterations, with no validation that the packed
 * payload actually contains ndpts*nbyte bits. The buffer fed to simunpack
 * (lfld / cgrib+ipos) is sized from the GRIB message length, but ndpts
 * comes from Section 3 (grid dimensions) and nbits from Section 5 (DRT),
 * which are independently attacker-controlled. gbits then reads past the
 * end of the allocated message buffer => heap-buffer-overflow READ.
 *
 * Any input where (ndpts * nbits) overruns the Section 7 data bytes is a
 * sibling of the recorded PoC. We reach the region through the public GDAL
 * open API, exactly as the GRIB driver does.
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

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static bool g_init = false;

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Force the GRIB decode path to actually unpack data (embed missing
    // values, normalise units) so we drive all the way into g2clib.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    return 0;
}

// Open the carved GRIB message through the real GDAL raster API, forcing the
// GRIB driver. Reads band 1, which triggers ReadGribData -> ReadGrib2Record
// -> unpk_grib2 -> ... -> g2_unpack7 -> simunpack -> gbits.
static void OpenAndTouch(const char *pszFilename)
{
    const char *const apszDrivers[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers,
        nullptr,
        nullptr);

    if (hDS == nullptr)
        return;

    // GRIBDataset::Open already reads band 1's data as part of building the
    // dataset (the crash-frame path). But explicitly exercise every band's
    // ReadBlock/IReadBlock too, re-entering LoadData -> ReadGribData for
    // subgrids the Open path may have skipped. This is the "sibling call
    // path" the generic raster fuzzer does not drive deterministically.
    const int nBands = GDALGetRasterCount(hDS);
    for (int b = 1; b <= nBands; ++b)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
        if (hBand == nullptr)
            continue;

        int nXSize = GDALGetRasterBandXSize(hBand);
        int nYSize = GDALGetRasterBandYSize(hBand);
        if (nXSize <= 0 || nYSize <= 0)
            continue;

        // Clamp read to a single scanline row to keep it cheap while still
        // forcing a full decode of the GRIB message for this band.
        int nReadX = nXSize;
        int nReadY = 1;
        if ((int64_t)nReadX > 4096) nReadX = 4096;

        size_t nBufSize = (size_t)nReadX * (size_t)nReadY * sizeof(double);
        void *pBuf = VSIMalloc(nBufSize);
        if (pBuf == nullptr)
            continue;

        GDALRasterIO(hBand, GF_Read,
                     0, 0, nReadX, nReadY,
                     pBuf, nReadX, nReadY,
                     GDT_Float64, 0, 0);

        VSIFree(pBuf);
    }

    GDALClose(hDS);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_init)
    {
        GDALAllRegister();
        g_init = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Same bytes-to-API mapping as the reference harness: the raw fuzz buffer
    // IS the file content, exposed through /vsimem with no re-encoding and no
    // length prefix. The recorded 179-byte GRIB2 PoC stays valid verbatim.
    const char *pszMemFile = "/vsimem/grib_fuzz.grb";

    VSILFILE *fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
    {
        CPLPopErrorHandler();
        return 0;
    }
    VSIFCloseL(fp);

    // Primary anchor: open and fully decode via the GRIB driver.
    OpenAndTouch(pszMemFile);

    // Sibling exploration: the g2clib decode path keeps a *static* subgrid
    // counter (subgNum / numfields in unpk_g2ncep) across calls. Re-opening
    // the same message a second time drives the "inew != 1" / subsequent
    // subgrid branch, which chooses different ndpts/nbits state and re-enters
    // simunpack/gbits along a path the first open did not — the same root
    // cause, reached differently.
    OpenAndTouch(pszMemFile);

    VSIUnlink(pszMemFile);
    CPLPopErrorHandler();
    return 0;
}