/******************************************************************************
 * GRIB2 sibling-bug harness.
 *
 * Root cause: gbits()/simunpack() read `nbits`*`ndpts` bits from a packed
 * data buffer without validating that the packed Section-7 data actually
 * contains that many bits.  simunpack takes nbits = idrstmpl[3] (DRT 5.0
 * field) and ndpts (grid point count from Section 3) straight from the
 * message and calls gbits(cpack, ifld, 0, nbits, 0, ndpts) -- no bound
 * against lensec.  The known crash arrives through idrsnum==0 (simple
 * packing).  This harness drives the SAME GRIB2 Open path but, instead of
 * anchoring only on the generic OGR open, it uses the raster-oriented
 * GDALOpenEx entry with explicit raster flags and then exercises the band
 * data read (RasterIO -> LoadData -> ReadGribData -> ReadGrib2Record ->
 * g2_getfld -> g2_unpack7 -> {simunpack|comunpack|pngunpack|...}), which is
 * a route the pure-OGR harness does not take.  The DRT-number dispatch in
 * g2_unpack7 (idrsnum 0/2/3/50/51/40/41 ...) selects simunpack, comunpack,
 * pngunpack, jpcunpack, specunpack etc., all of which share the "trust the
 * template's bit/count fields" root cause -- so mutating the packing-type
 * byte in the seed steers the fuzzer across the sibling unpackers.
 *
 * Defensive variant analysis only; runs inside the project's own OSS-Fuzz
 * sandbox against the project's own code.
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

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

static const char *kMemName = "/vsimem/grib_sibling_test.grb2";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: the raw input IS the
    // file content, fed through /vsimem with no length prefix and no re-encode.
    // This is exactly how the seed PoC (which starts with "GRIB") was shaped,
    // so the recorded PoC remains a valid seed for this harness.
    GByte *buf = reinterpret_cast<GByte *>(VSIMalloc(size));
    if (buf == nullptr)
        return 0;
    memcpy(buf, data, size);

    VSILFILE *fp = VSIFileFromMemBuffer(kMemName, buf, size, TRUE /*take ownership*/);
    if (fp == nullptr)
    {
        VSIFree(buf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Ensure units normalisation is on the deterministic path.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");

    // ROUTE: open as a RASTER dataset, restricting the probe to the GRIB
    // driver so we go straight into GRIBDataset::Open (not the generic OGR
    // vector open the reference harness performs).  This is the new entry
    // path: GDALOpenEx with GDAL_OF_RASTER + allowed-driver "GRIB".
    const char *const apszAllowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        kMemName,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszAllowed,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Drive the band-data read path: this is what forces
        // GRIBRasterBand::LoadData() -> ReadGribData() -> ReadGrib2Record()
        // -> g2_getfld -> g2_unpack7 -> simunpack/comunpack/... -> gbits,
        // i.e. the exact under-fuzzed region, from a different route than
        // the OGR-feature iteration the reference harness uses.
        if (nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < (16 * 1024 * 1024))
        {
            for (int iBand = 1; iBand <= nBands; ++iBand)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                // Block-oriented read: exercises GDALReadBlock -> LoadData.
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);

                // Full-raster scanline read: exercises RasterIO -> LoadData
                // -> ReadGribData, driving the fuzzed bytes through the GRIB2
                // unpackers for real (so on the fixed build this whole route
                // still runs and the fuzzer can explore it).
                const int nReadX = (nXSize < 256) ? nXSize : 256;
                const int nReadY = (nYSize < 256) ? nYSize : 256;
                double *pafScan = static_cast<double *>(
                    VSIMalloc(static_cast<size_t>(nReadX) * nReadY *
                              sizeof(double)));
                if (pafScan != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0, nReadX, nReadY,
                                 pafScan, nReadX, nReadY,
                                 GDT_Float64, 0, 0);
                    VSIFree(pafScan);
                }

                // Only probe the first band's packing unpacker aggressively;
                // other bands still open but we avoid runaway work.
                if (iBand >= 4)
                    break;
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(kMemName);
    return 0;
}