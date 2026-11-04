/******************************************************************************
 * GRIB2 decode harness — probes the root cause behind the heap-buffer-overflow
 * in gbits() reached via the degrib18 g2clib unpacker.
 *
 * Root cause: g2_unpack7()/simunpack() size the output field array ndpts and
 * pass the packed-data pointer plus a bit width (nbits = idrstmpl[3]) to
 * gbits(), which reads ndpts * nbits bits starting at cpack+ipos with NO bound
 * on the number of bytes actually present in the GRIB message. A section-7
 * length / data-representation-template that claims more data points or wider
 * fields than the message physically contains makes gbits walk past the end
 * of the allocated ipack buffer (allocated in ReadGrib2Record, degrib2.cpp:916).
 *
 * The public route in is GDALOpenEx on the GRIB driver, which runs the GRIB
 * dataset Open() -> ReadGribData -> ReadGrib2Record -> unpk_grib2 ->
 * unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits chain.
 *
 * We anchor on the reference OGR harness's bytes-to-API mapping (write the raw
 * input into a /vsimem file, then open it) and diverge by driving the raster
 * side of GDAL (GDALOpenEx with GDAL_OF_RASTER) so the GRIB reader's data
 * unpacking is actually exercised, plus a re-open to catch re-entrant /
 * subgrid state bugs.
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

#define MEM_FILENAME "/vsimem/grib_fuzz.grib2"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep the data unpacking path live: force metric normalization on so
    // ReadGrib2Record continues into the decode after the header probe.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    GDALAllRegister();
    return 0;
}

static void ExerciseDataset(GDALDatasetH hDS)
{
    if (hDS == nullptr)
        return;

    const int nBands = GDALGetRasterCount(hDS);
    // Walk every band and force a block read: this is what pulls the GRIB
    // reader into LoadData -> ReadGribData -> ReadGrib2Record -> ... -> gbits
    // for the actual pixel data (the Open() path only reads band 1).
    for (int i = 1; i <= nBands; ++i)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if (hBand == nullptr)
            continue;

        int nXSize = GDALGetRasterBandXSize(hBand);
        int nYSize = GDALGetRasterBandYSize(hBand);
        if (nXSize <= 0 || nYSize <= 0)
            continue;

        // Clamp to avoid pathological huge allocations that are not the bug
        // we are chasing; we only need enough to trigger the unpack.
        int nReadX = nXSize > 256 ? 256 : nXSize;
        int nReadY = nYSize > 256 ? 256 : nYSize;

        int nBlockXSize = 0;
        int nBlockYSize = 0;
        GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

        // Read a window: triggers the block decode path.
        size_t bufCount =
            static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY);
        if (bufCount == 0 || bufCount > (16u * 1024u * 1024u))
            continue;

        double *pafBuf =
            static_cast<double *>(VSIMalloc(bufCount * sizeof(double)));
        if (pafBuf == nullptr)
            continue;

        CPLErr eErr = GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                                   pafBuf, nReadX, nReadY, GDT_Float64, 0, 0);
        (void)eErr;
        VSIFree(pafBuf);

        // Also flush a block directly if the window read did not cover it.
        if (nBlockXSize > 0 && nBlockYSize > 0)
        {
            size_t blkCount = static_cast<size_t>(nBlockXSize) *
                              static_cast<size_t>(nBlockYSize);
            if (blkCount > 0 && blkCount <= (16u * 1024u * 1024u))
            {
                double *pafBlk = static_cast<double *>(
                    VSIMalloc(blkCount * sizeof(double)));
                if (pafBlk)
                {
                    GDALReadBlock(hBand, 0, 0, pafBlk);
                    VSIFree(pafBlk);
                }
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Anchor: same bytes-to-API mapping as the reference harness —
    // raw input bytes become the file content, no re-encoding.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutations stay on the target code path,
    // and open as a raster dataset — that is the route into the GRIB2 unpack
    // chain that reaches gbits().
    const char *const apszAllowed[] = {"GRIB", nullptr};

    // Primary open: drives GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
    // -> unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack
    // -> gbits (band 1 is decoded during Open).
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed, nullptr, nullptr);

    // Explore around the anchor: pull every band/block through the decoder,
    // which exercises LoadData -> ReadGribData for subgrids/bands the Open()
    // path never touched.
    ExerciseDataset(hDS);

    if (hDS != nullptr)
        GDALClose(hDS);

    // Re-entrant / repeated-use sibling probe: open again, let it probe inner
    // subgrids via a second pass (static subgNum/numfields state in
    // unpk_g2ncep is exactly the kind of state a one-shot harness misses).
    GDALDatasetH hDS2 = GDALOpenEx(MEM_FILENAME,
                                   GDAL_OF_RASTER | GDAL_OF_READONLY,
                                   apszAllowed, nullptr, nullptr);
    ExerciseDataset(hDS2);
    if (hDS2 != nullptr)
        GDALClose(hDS2);

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}