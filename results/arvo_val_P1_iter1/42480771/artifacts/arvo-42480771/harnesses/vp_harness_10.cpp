/******************************************************************************
 * Variant-analysis fuzz harness for the GRIB2 g2clib unpack path.
 *
 * Root cause under study: gbits() / simunpack() in the degrib18 g2clib copy
 * read packed data bytes (cpack+ipos ... cpack+ipos+ndpts*nbits/8) without
 * validating that the Section 7 payload is actually long enough for the
 * ndpts * nbits bits implied by the Section 5 / template metadata.  The out
 * of bounds READ in gbits (gbits.c:49, "*(in+l_index)") happens because
 * ndpts and nbits come from section headers while the backing buffer
 * c_ipack was sized only from the declared GRIB message length
 * (degrib2.cpp:916).  Any mismatch between the declared data-point count /
 * bit-width and the real tail length is a sibling.
 *
 * The only public route into this code is the GRIB raster driver, reached
 * through GDALOpenEx.  We open the fuzzed bytes as an in-memory dataset,
 * which drives GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
 * unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack ->
 * gbits.  To exercise the touched region deeper than a bare Open, we also
 * iterate the raster bands and read blocks (GRIBRasterBand::LoadData ->
 * ReadGribData), which re-enters the same unpacker along a different
 * subgrid / caller path.
 *
 * The recorded PoC is passed through to the API byte-for-byte via an
 * in-memory file, exactly as the reference OGR harness mapped bytes->API,
 * so the PoC remains a valid seed.  We use the raster GDAL open API instead
 * of OGROpen because GRIB is a raster driver.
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

static bool g_registered = false;

extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char *** argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep the units code path exercised (it calls into the metadata derived
    // from the same section headers that drive the unpacker).
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_registered)
    {
        GDALAllRegister();
        g_registered = true;
    }

    // Anchor: hand the fuzzed bytes to the API exactly as-is (no length
    // prefix, no re-encoding) through an in-memory file.  This preserves the
    // bytes->API mapping that makes the recorded PoC a valid seed.
    const char *pszFilename = "/vsimem/grib_variant_in";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutations stay on the path of interest
    // and we don't spend the budget in unrelated raster drivers.
    const char *const apszAllowed[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_INTERNAL,
        apszAllowed,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        // Drive deeper into the unpacker: GRIBDataset::Open only unpacks the
        // first band; reading each band (and blocks) re-enters
        // ReadGribData -> ReadGrib2Record -> ... -> gbits for other subgrids
        // and along the LoadData caller path, probing the same root-cause
        // assumption (declared ndpts/nbits vs. real tail length) on inputs
        // the plain Open never unpacks.
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands && iBand <= 64; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if (nBlockXSize <= 0 || nBlockYSize <= 0)
                continue;

            // Cap total work to avoid timeouts on huge declared dimensions,
            // while still forcing at least the first few blocks to be
            // decoded (which is where the unpacker runs).
            const int nBlocksX = (nXSize + nBlockXSize - 1) / nBlockXSize;
            const int nBlocksY = (nYSize + nBlockYSize - 1) / nBlockYSize;

            // Allocate a scratch buffer for one block.
            GDALDataType eDT = GDALGetRasterDataType(hBand);
            int nDTSize = GDALGetDataTypeSizeBytes(eDT);
            if (nDTSize <= 0)
                nDTSize = 8;

            size_t nBufBytes =
                static_cast<size_t>(nBlockXSize) *
                static_cast<size_t>(nBlockYSize) *
                static_cast<size_t>(nDTSize);
            if (nBufBytes == 0 || nBufBytes > (64u * 1024u * 1024u))
                continue;

            void *pBuf = VSIMalloc(nBufBytes);
            if (pBuf == nullptr)
                continue;

            int nReadBlocks = 0;
            for (int by = 0; by < nBlocksY && nReadBlocks < 8; ++by)
            {
                for (int bx = 0; bx < nBlocksX && nReadBlocks < 8; ++bx)
                {
                    // ReadBlock -> IReadBlock -> LoadData -> ReadGribData,
                    // re-entering the g2clib unpacker.
                    GDALReadBlock(hBand, bx, by, pBuf);
                    ++nReadBlocks;
                }
            }

            VSIFree(pBuf);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}