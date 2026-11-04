#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include <vector>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test"
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

static constchar *g_oracle_msg = NULL;

// Oracle: the GRIB "simple packing" decode path in simunpack/gbits assumes
// that the number of bits advertised by the Data Representation Template
// (idrstmpl[3], aka nbits) multiplied by the number of data points (ndpts)
// never over-reads the section-7 buffer. The original crash is a read past
// the end of the section-7 allocation made at degrib2.cpp:916. The root
// cause is: the length of the DATA actually stored (sized from the GRIB
// message lengths) is never reconciled with nbits*ndpts implied by the
// template. A correct implementation must either reject the field or clamp;
// never silently read beyond the allocation.
//
// We cannot introspect degrib's private buffers from here, so our distinct
// contribution is a metamorphic / idempotence oracle layered on top of the
// public open path: opening the SAME bytes twice via GDALOpenEx must yield
// the same decision (both succeed, or both fail). A fix that introduces a
// stateful miss (e.g. a static counter inside unpk_g2ncep that is only reset
// on the first-grid path) would diverge here; the vulnerable code keeps a
// `static unsigned int subgNum` and a `static sInt4 numfields` which make it
// a prime candidate for cross-invocation state leakage.

static GDALDatasetH OpenFromMem(const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        static_cast<vsi_l_offset>(len), FALSE);
    if (fp)
        VSIFCloseL(fp);

    const char *const apszDrivers[] = {"GRIB", NULL};
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszDrivers, NULL, NULL);
    return hDS;
}

static void DrainBands(GDALDatasetH hDS)
{
    if (!hDS)
        return;
    int nBands = GDALGetRasterCount(hDS);
    int nXSize = GDALGetRasterXSize(hDS);
    int nYSize = GDALGetRasterYSize(hDS);
    // Force the band-data read path (LoadData -> ReadGribData ->
    // ReadGrib2Record -> unpk_grib2 -> g2_getfld -> g2_unpack7 -> simunpack
    // -> gbits), which is exactly the crashing call chain.
    if (nXSize <= 0 || nYSize <= 0)
        return;
    // Clamp to a sane window so we don't try to allocate absurd scanlines.
    int nReadX = nXSize > 256 ? 256 : nXSize;
    int nReadY = nYSize > 256 ? 256 : nYSize;
    std::vector<double> scan;
    scan.resize(static_cast<size_t>(nReadX));
    for (int b = 1; b <= nBands; ++b)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
        if (!hBand)
            continue;
        for (int y = 0; y < nReadY; ++y)
        {
            CPLErr e = GDALRasterIO(hBand, GF_Read, 0, y, nReadX, 1,
                                    scan.data(), nReadX, 1, GDT_Float64, 0, 0);
            (void)e;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16)
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- First open: the anchor path. Drive it deep into the GRIB2 unpack
    //     code by actually reading raster data. ---
    CPLErrorReset();
    GDALDatasetH hDS1 = OpenFromMem(data, size);
    bool ok1 = (hDS1 != NULL);
    if (hDS1)
        DrainBands(hDS1);

    // --- Second open of identical bytes. For the GRIB driver this exercises
    //     the same static-state-bearing unpk_g2ncep code path again; a
    //     correct implementation must make the same open decision for the
    //     same bytes. A divergence indicates state leaking across messages
    //     (the same family of bug as the sub-grid/ndpts mismatch). ---
    CPLErrorReset();
    GDALDatasetH hDS2 = OpenFromMem(data, size);
    bool ok2 = (hDS2 != NULL);
    if (hDS2)
        DrainBands(hDS2);

    // Metamorphic / idempotence oracle on the open decision.
    if (ok1 != ok2)
    {
        g_oracle_msg =
            "GRIBDataset::Open non-deterministic for identical bytes "
            "(stateful decode leak in GRIB2 unpack path)";
    }

    // Also compare declared geometry: two opens of the same bytes must
    // report identical raster dimensions and band count.
    if (hDS1 && hDS2)
    {
        if (GDALGetRasterXSize(hDS1) != GDALGetRasterXSize(hDS2) ||
            GDALGetRasterYSize(hDS1) != GDALGetRasterYSize(hDS2) ||
            GDALGetRasterCount(hDS1) != GDALGetRasterCount(hDS2))
        {
            g_oracle_msg =
                "GRIBDataset::Open geometry differs for identical bytes";
        }
    }

    if (hDS1)
        GDALClose(hDS1);
    if (hDS2)
        GDALClose(hDS2);

    VSIUnlink(MEM_FILENAME);

    CPLPopErrorHandler();

    if (g_oracle_msg)
    {
        fprintf(stderr, "[oracle:grib-open-determinism] %s\n", g_oracle_msg);
        std::abort();
    }

    return 0;
}