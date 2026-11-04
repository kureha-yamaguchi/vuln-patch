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

static int gInit = 0;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!gInit)
    {
        GDALAllRegister();
        gInit = 1;
    }

    // Keep the reference harness's byte-to-API mapping exactly:
    // write (data, size) verbatim to an in-memory file and open it.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary anchor route: GDALOpen -> GRIBDataset::Open ->
    // ReadGribData -> ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep ->
    // g2_getfld -> g2_unpack7 -> (simunpack|pngunpack|comunpack) -> gbits
    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);

    if (hDS != nullptr)
    {
        // Explore: drive band data reads (LoadData / RasterIO path),
        // which re-enters ReadGribData for subgrids/later bands,
        // exercising the gbits region along a different caller.
        int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 8; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            // Clamp the window to something small/safe so per-input work
            // stays cheap; the overflow happens inside the unpacker, not
            // here, so a 1-row read is enough to drive the decode path.
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            int nReadX = nXSize > 256 ? 256 : nXSize;

            double *pafScan =
                static_cast<double *>(VSIMalloc3(sizeof(double), nReadX, 1));
            if (pafScan != nullptr)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                             pafScan, nReadX, 1, GDT_Float64, 0, 0);
                VSIFree(pafScan);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}