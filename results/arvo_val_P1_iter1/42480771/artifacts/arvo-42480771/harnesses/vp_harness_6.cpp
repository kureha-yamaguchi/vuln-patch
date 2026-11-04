/******************************************************************************
 * GRIB2 variant-analysis fuzz harness.
 *
 * Root cause under study: g2clib's gbits()/simunpack() path (reached via the
 * GRIB driver in GDALOpenEx) trusts the Data Representation Template's "number
 * of bits" and "number of data points" fields to describe a bitstream that
 * actually fits inside the Section 7 buffer.  simunpack() allocates `ndpts`
 * output words but gbits() walks `ndpts * nbits` bits straight off the packed
 * data pointer with no bound against the section/message length, so any GRIB2
 * message whose template claims more bits than the file provides drags gbits
 * past the end of the ReadGrib2Record() allocation (heap-buffer-overflow READ).
 *
 * The recorded PoC is a GRIB2 file opened through GDALOpenEx.  We keep the
 * reference harness's bytes-to-API mapping exactly (write the raw bytes into a
 * /vsimem file, then open it), so the seed stays valid.  We then EXPLORE around
 * the anchor: re-open the same parsed state through the full GDAL open +
 * raster-read path so the GRIB driver's LoadData()/ReadGribData() route into
 * g2_getfld -> g2_unpack7 -> simunpack -> gbits, and we vary open flags to
 * exercise the different band/metadata call paths that all land in the same
 * unpack code.  Fuzzer mutations of the DRT bit-count and ndpts fields are what
 * produce sibling overflows.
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

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep unit normalization on its default path; this touches CPLTestBool /
    // CPLGetConfigOption inside ReadGribData, part of the reachable region.
    GDALAllRegister();
    return 0;
}

// Exercise every raster band of an opened dataset: forces GRIBRasterBand to
// actually unpack data, i.e. LoadData() -> ReadGribData() -> ReadGrib2Record()
// -> unpk_grib2 -> g2_getfld -> g2_unpack7 -> simunpack -> gbits.
static void DrainDataset(GDALDatasetH hDS)
{
    if (hDS == nullptr)
        return;

    const int nBands = GDALGetRasterCount(hDS);
    for (int iBand = 1; iBand <= nBands; ++iBand)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if (hBand == nullptr)
            continue;

        int nXSize = GDALGetRasterBandXSize(hBand);
        int nYSize = GDALGetRasterBandYSize(hBand);

        // Guard against pathological dimensions so we don't OOM before the
        // unpack path even runs; the overflow we probe is in the bitstream
        // walk, not in our own buffer sizing.
        if (nXSize <= 0 || nYSize <= 0)
            continue;
        if (static_cast<int64_t>(nXSize) * nYSize > (64 * 1024 * 1024))
            continue;

        // Read the whole band in one block-sized chunk. This drives the GRIB
        // unpacker over the whole Section 7 bitstream.
        int nBlockX = 0, nBlockY = 0;
        GDALGetBlockSize(hBand, &nBlockX, &nBlockY);

        // Reading a single pixel still triggers LoadData() for GRIB, which is
        // where the whole grid is decoded. That is the cheapest way to reach
        // the gbits() loop.
        float fVal = 0.0f;
        CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                   0, 0, 1, 1,
                                   &fVal, 1, 1, GDT_Float32,
                                   0, 0);
        (void)eErr;

        // Also pull metadata, another consumer of the parsed GRIB structures.
        GDALGetRasterNoDataValue(hBand, nullptr);
        GDALGetRasterDataType(hBand);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (8 * 1024 * 1024))
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- ANCHOR: same bytes-to-API mapping as the reference harness. ---
    // Write the raw fuzz bytes into an in-memory file; open through GDAL so the
    // GRIB driver's Identify/Open -> ReadGribData path consumes the message.
    const char *pszMemFile = "/vsimem/grib_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
    {
        CPLPopErrorHandler();
        return 0;
    }
    VSIFCloseL(fp);

    // Primary open: restrict to the GRIB driver so mutated inputs reliably
    // reach the unpack code instead of being claimed by some other driver.
    const char *const apszDrivers[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        pszMemFile,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers,
        nullptr,
        nullptr);

    // EXPLORE #1: force the band unpack path (gbits) on the primary open.
    DrainDataset(hDS);

    if (hDS != nullptr)
        GDALClose(hDS);

    // EXPLORE #2: re-open without the driver restriction and without forcing a
    // raster kind, so the generic open probe (another route into GRIBDataset
    // ::Open, which itself calls ReadGribData for the first band) runs on the
    // same parsed state. Re-entrant use of the GRIB unpacker surfaces siblings
    // that depend on static state (e.g. unpk_g2ncep's subgNum/numfields).
    GDALDatasetH hDS2 = GDALOpenEx(
        pszMemFile,
        GDAL_OF_READONLY,
        nullptr,
        nullptr,
        nullptr);
    DrainDataset(hDS2);
    if (hDS2 != nullptr)
        GDALClose(hDS2);

    VSIUnlink(pszMemFile);
    CPLPopErrorHandler();
    return 0;
}