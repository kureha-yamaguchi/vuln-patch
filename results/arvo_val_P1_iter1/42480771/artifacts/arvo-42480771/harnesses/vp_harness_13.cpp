/******************************************************************************
 * GRIB2 decoder sibling-bug harness.
 *
 * Root cause (from the crash report): simunpack() -> gbits() unpacks `ndpts`
 * values of `nbits` each out of the Section 7 data buffer with NO bounds check
 * against how many bytes that buffer actually holds.  g2_unpack7() allocates
 * `lfld = calloc(ndpts, sizeof(g2float))`, and ReadGrib2Record() (degrib2.cpp
 * :916) allocated the packed message buffer (c_ipack) from the file length,
 * but gbits() reads `in[nbit/8 ...]` driven by (ndpts, nbits) that come from
 * the parsed grid-definition / data-representation templates — values the
 * attacker controls independently of the actual Section 7 byte count.  When
 * ndpts*nbits overruns the real packed bytes, gbits() does a heap READ past
 * the end of c_ipack.  Siblings: the same unchecked (ndpts, nbits)-driven read
 * is reachable through comunpack(), pngunpack(), jpcunpack(), specunpack() and
 * the other g2_unpackN routines, i.e. any DRS template, and through any band
 * (not just band 1) via GRIBRasterBand::LoadData().
 *
 * We drive the real public API (GDALOpenEx on the GRIB driver) exactly the way
 * the reference harness turns bytes into a /vsimem file, then push deeper by
 * forcing the raster-band read path (RasterIO / GetMetadata) which the generic
 * OGR harness never does.  Mutations of the seed PoC vary ndpts/nbits and the
 * DRS template number, exercising every unpack path above.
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

#define MEM_FILENAME "/vsimem/grib_sibling_test"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep the GRIB decoder from rejecting bizarre fuzz content early, matching
    // the FUZZING_BUILD_MODE path inside GRIBDataset::Open (Identify skipped).
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 16)
        return 0;

    // Same bytes-to-API mapping as the reference harness: write the raw fuzz
    // bytes verbatim into an in-memory file and let the driver parse them.
    // No length prefix, no re-encoding — the recorded GRIB PoC stays valid.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so every byte-mutation stays on the GRIB2
    // unpack path that contains gbits()/simunpack()/comunpack()/...
    const char *const apszAllowed[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Opening already drove band 1 through ReadGribData -> ReadGrib2Record
        // -> g2_getfld -> g2_unpack7 -> simunpack -> gbits (the crash chain).
        // Now explore the SIBLINGS: force every band through its own decode
        // (LoadData) via RasterIO, so bands >1 and other DRS templates get the
        // same unchecked ndpts/nbits-driven reads, not just band 1.
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 64)
            nBands = 64;  // bound work per input

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            // Trigger band metadata (another route into the decoder).
            CSLDestroy(CSLDuplicate(
                const_cast<char **>(GDALGetMetadata(hBand, nullptr))));

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Read one scanline block near the top — this invokes
            // GRIBRasterBand::IReadBlock -> LoadData -> ReadGribData, pushing
            // the full Section 7 unpack through gbits() for this band.
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if (nBlockXSize <= 0 || nBlockYSize <= 0)
                continue;

            // Cap allocation to avoid OOM on pathological declared sizes while
            // still forcing the decode of real data bytes.
            const int nReadX = nBlockXSize > 4096 ? 4096 : nBlockXSize;
            const int nReadY = nBlockYSize > 4096 ? 4096 : nBlockYSize;

            size_t nBufSize = static_cast<size_t>(nReadX) *
                              static_cast<size_t>(nReadY) * sizeof(double);
            if (nBufSize == 0 || nBufSize > (64u * 1024u * 1024u))
                continue;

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

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}