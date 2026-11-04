/******************************************************************************
 * GRIB2 unpacker sibling-bug harness.
 *
 * Root cause (from the crash report): g2_unpack7 -> simunpack -> gbits reads
 * packed data bits out of the Section 7 buffer without bounding the number of
 * data points (ndpts) / packed byte count against the actual length of the
 * allocated GRIB message buffer. gbits indexes cpack+l_index driven by
 * ndpts*nbits bits, so a Section 3 / Section 5 that advertise a large grid
 * (ndpts) combined with a short Section 7 overruns the heap buffer that was
 * allocated in ReadGrib2Record.
 *
 * The public route in is the GRIB raster driver: GDALOpenEx picks the GRIB
 * driver for a "GRIB"-magic file, and GRIBDataset::Open drives
 * ReadGribData -> ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep -> g2_getfld
 * -> g2_unpack7 -> simunpack/comunpack -> gbits.
 *
 * This harness preserves the byte-to-API mapping of the reference OGR harness
 * (write (data,size) verbatim to a /vsimem file, then open it) but diverges by
 * driving the GDAL *raster* open path (so the GRIB driver is reached) and by
 * actually exercising the raster bands (RasterIO / block reads), which forces
 * GRIBRasterBand::LoadData -> ReadGribData for every band -- a second, distinct
 * call path into the same vulnerable unpacker than the one taken during
 * GRIBDataset::Open's first-band probe.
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

#define MEM_FILENAME "/vsimem/gribtest.grib"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    if (argc && *argc > 0 && argv && *argv)
    {
        const char *exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    // Keep the unpacker honest: do not let normalization short-circuit
    // the data-decoding path we want to reach.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // The unpacker route needs at least a GRIB section-0 header to bite.
    if (size < 16)
        return 0;

    // Anchor: write the fuzzed bytes verbatim into an in-memory file, exactly
    // as the reference harness feeds OGROpen -- this keeps the recorded PoC a
    // valid seed. FALSE => VSIFileFromMemBuffer does not take ownership.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so we drive straight into the vulnerable
    // region rather than letting another driver claim the bytes.
    const char *const apszAllowed[] = {"GRIB", nullptr};

    // This open already triggers GRIBDataset::Open -> ReadGribData ->
    // ReadGrib2Record -> ... -> gbits for the first band (the exact original
    // crash path).
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // EXPLORE: drive the same parsed state through additional call paths.
        // Reading each band forces GRIBRasterBand::LoadData -> ReadGribData,
        // a second entry into ReadGrib2Record -> g2_getfld -> g2_unpack7 ->
        // simunpack/comunpack -> gbits, for every subgrid/band -- paths not
        // taken by the initial Open() probe.
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            // Block-level read: goes through the band's IReadBlock, which for
            // GRIB triggers LoadData / the unpacker.
            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if (nBXSize > 0 && nBYSize > 0 &&
                static_cast<int64_t>(nBXSize) * nBYSize <= (16 * 1024 * 1024))
            {
                void *pBlock = VSIMalloc3(nBXSize, nBYSize, sizeof(double));
                if (pBlock != nullptr)
                {
                    // Read a couple of blocks to force a decode.
                    CPLErr e1 = GDALReadBlock(hBand, 0, 0, pBlock);
                    (void)e1;
                    if (nYSize > nBYSize)
                    {
                        CPLErr e2 = GDALReadBlock(hBand, 0, 1, pBlock);
                        (void)e2;
                    }
                    VSIFree(pBlock);
                }
            }

            // RasterIO over a bounded window: another distinct decode route.
            if (nXSize > 0 && nYSize > 0)
            {
                const int nRX = (nXSize < 32) ? nXSize : 32;
                const int nRY = (nYSize < 32) ? nYSize : 32;
                const size_t nPix = static_cast<size_t>(nRX) * nRY;
                double *pafScan =
                    static_cast<double *>(VSIMalloc(nPix * sizeof(double)));
                if (pafScan != nullptr)
                {
                    CPLErr e3 = GDALRasterIO(hBand, GF_Read, 0, 0, nRX, nRY,
                                             pafScan, nRX, nRY, GDT_Float64,
                                             0, 0);
                    (void)e3;
                    VSIFree(pafScan);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}