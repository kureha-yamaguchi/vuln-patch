#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib2"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    // Feed the raw fuzz bytes verbatim to the in-memory file, exactly as
    // the reference harness does (no prefix, no length, no re-encoding).
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Anchor: open the raw GRIB2 blob. GRIBDataset::Open reads the first band
    // during Open, which drives ReadGrib2Record -> g2_getfld -> g2_unpack7 ->
    // (simunpack / comunpack / pngunpack) -> gbits. For DRS templates 40/41
    // (PNG packing) this routes into pngunpack, the assigned sibling site.
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exploration: drive band data reads (GRIBRasterBand::LoadData path),
        // which re-enters ReadGribData for subgrids/later bands.
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nBlockX = 0, nBlockY = 0;
            GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
            if (nBlockX <= 0 || nBlockY <= 0)
                continue;

            // Read a single block to force decode of the band's GRIB message.
            size_t nTypeSize = static_cast<size_t>(
                GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand)));
            if (nTypeSize == 0)
                nTypeSize = 8;

            // Cap block area to avoid huge allocations on absurd grids.
            if (static_cast<int64_t>(nBlockX) * nBlockY <= (1 << 20))
            {
                void *pBlock = VSIMalloc(static_cast<size_t>(nBlockX) *
                                         nBlockY * nTypeSize);
                if (pBlock != nullptr)
                {
                    int nBlocksX = (nXSize + nBlockX - 1) / nBlockX;
                    int nBlocksY = (nYSize + nBlockY - 1) / nBlockY;
                    if (nBlocksX < 1) nBlocksX = 1;
                    if (nBlocksY < 1) nBlocksY = 1;
                    // Read first block (triggers LoadData).
                    GDALReadBlock(hBand, 0, 0, pBlock);
                    VSIFree(pBlock);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}