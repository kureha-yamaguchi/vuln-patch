#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test.grib2"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Feed the PoC bytes to the API exactly the way the reference harness does:
    // write the raw (data,size) into an in-memory file and open it with GDAL.
    // This preserves the byte-to-API mapping so the recorded PoC still
    // triggers the original site (simunpack -> gbits), while GRIB messages
    // with DRS template 40/41 reach pngunpack -> gbits (the H2 sibling).
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Direct route: open the GRIB blob. GRIBDataset::Open reads the first band
    // via ReadGribData -> ReadGrib2Record -> g2_getfld -> g2_unpack7, which
    // dispatches to simunpack / comunpack / pngunpack depending on idrsnum
    // carried in Section 5. Letting the fuzzer mutate the raw bytes explores
    // all those dispatch branches, including PNG (40/41).
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);
    if (hDS)
    {
        // Drive band data reads too: this reaches GRIBRasterBand::LoadData
        // -> ReadGribData (the other caller) for subgrids / later bands,
        // exercising the same unchecked-ndpts unpack path through RasterIO.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Clamp the request to a tiny window so per-input work stays small,
            // but still forces LoadData to unpack the data section.
            int nReadX = nXSize > 8 ? 8 : nXSize;
            int nReadY = nYSize > 8 ? 8 : nYSize;
            double buf[64];
            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                         buf, nReadX, nReadY, GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}