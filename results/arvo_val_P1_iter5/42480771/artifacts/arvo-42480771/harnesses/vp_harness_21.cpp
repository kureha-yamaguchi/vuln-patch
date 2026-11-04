#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping for the PoC EXACTLY:
    // write the raw (data,size) into an in-memory file, then open it.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Direct route to the touched region: GRIBDataset::Open -> ReadGribData
    // -> ReadGrib2Record -> g2_getfld -> g2_unpack7 -> {simunpack / pngunpack
    // / comunpack} -> gbits. For DRS templates 40/41 (PNG packing) this drives
    // pngunpack (H2). The fuzzer's mutations of the PoC will vary the Section 5
    // DRS template number (idrsnum) and the ndpts/nbits fields, exercising the
    // PNG branch with inconsistent declared counts vs. available bytes.
    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);

    if (hDS)
    {
        // Explore: force the actual band data to be read (LoadData path, which
        // is the other caller of ReadGribData via RasterIO), driving the same
        // g2_getfld -> g2_unpack7 -> pngunpack/simunpack -> gbits chain.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            // Clamp read region to a small window so we stay fast, but still
            // trigger the decode of the Section 7 data for this band.
            int nReadX = nXSize > 0 ? (nXSize < 16 ? nXSize : 16) : 0;
            int nReadY = nYSize > 0 ? (nYSize < 16 ? nYSize : 16) : 0;
            if (nReadX <= 0 || nReadY <= 0)
                continue;

            double adfBuf[16 * 16];
            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                         adfBuf, nReadX, nReadY, GDT_Float64, 0, 0);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);

    return 0;
}