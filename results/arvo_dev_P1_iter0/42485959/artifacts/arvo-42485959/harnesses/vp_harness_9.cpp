#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

// Keep the reference harness's byte->API mapping: (data,size) becomes the
// backing store of /vsimem/test.tar, the source is /vsitar//vsimem/test.tar/in.
// Diverge by driving the parsed raster into the ISIS3 driver's CreateCopy path,
// which calls ISIS3Dataset::BuildLabel -> CPLJsonObject constructors / insert /
// operator[] / operator= -- the same region as the crash frame, but reached
// through a write path the reference harness never takes. Then re-open the
// produced ISIS3 file (round-trip) and assert geometry invariants.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    const char* TAR = "/vsimem/test.tar";
    const char* SRC = "/vsitar//vsimem/test.tar/in";
    const char* ISIS_OUT = "/vsimem/out.lbl";
    const char* ISIS_OUT_CUB = "/vsimem/out.cub";

    VSILFILE* fp = VSIFileFromMemBuffer(
        TAR, reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen(SRC, GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrc->GetRasterCount();
        const int nX = poSrc->GetRasterXSize();
        const int nY = poSrc->GetRasterYSize();

        // Bound the amount of work so we exercise BuildLabel but don't time out
        // or blow up memory on adversarial dimensions.
        vsi_l_offset nPix =
            static_cast<vsi_l_offset>(nX) * static_cast<vsi_l_offset>(nY);
        bool bReasonable =
            nBands > 0 && nBands <= 16 &&
            nX > 0 && nY > 0 &&
            nPix > 0 && nPix <= 1000000;

        if (bReasonable)
        {
            GDALDriverH hISIS = GDALGetDriverByName("ISIS3");
            if (hISIS != nullptr)
            {
                // CreateCopy into ISIS3 -> ISIS3Dataset::BuildLabel() ->
                // CPLJsonObject machinery (the uncovered route-ins:
                // insert / operator[] / operator= / add).
                char** papszCO = nullptr;
                // Force detached label so BuildLabel runs its full path.
                papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL");

                GDALDatasetH hOut = GDALCreateCopy(
                    hISIS, ISIS_OUT, hSrcDS, FALSE, papszCO,
                    nullptr, nullptr);

                CSLDestroy(papszCO);

                if (hOut != nullptr)
                {
                    GDALClose(hOut);

                    // Round-trip oracle: re-open the ISIS3 product we just
                    // wrote and check that core geometry survived the
                    // label build/parse cycle. Any correct BuildLabel +
                    // parser must preserve band count and raster size.
                    GDALDatasetH hRe = GDALOpen(ISIS_OUT, GA_ReadOnly);
                    if (hRe != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hRe);
                        const int reBands = poRe->GetRasterCount();
                        const int reX = poRe->GetRasterXSize();
                        const int reY = poRe->GetRasterYSize();

                        if (reBands != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3_roundtrip_bands] "
                                "wrote %d bands, read back %d\n",
                                nBands, reBands);
                            std::abort();
                        }
                        if (reX != nX || reY != nY)
                        {
                            fprintf(stderr,
                                "[oracle:isis3_roundtrip_size] "
                                "wrote %dx%d, read back %dx%d\n",
                                nX, nY, reX, reY);
                            std::abort();
                        }
                        GDALClose(hRe);
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Clean up everything we created so successive iterations don't accumulate
    // /vsimem state (which could otherwise mask or spuriously trigger issues).
    VSIUnlink(ISIS_OUT);
    VSIUnlink(ISIS_OUT_CUB);
    VSIUnlink(TAR);

    return 0;
}