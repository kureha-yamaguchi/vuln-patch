#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar holding a member named 'in' that is the
    // ISIS3-labelled dataset.  We keep (data,size) unchanged.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 1) Open the ISIS3 dataset so the driver parses the label and builds the
    //    CPLJsonObject map via insert (the anchored path).
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        // 2) NEW ROUTE: re-emit this parsed dataset *through the ISIS3 driver's
        //    CreateCopy path*, which calls ISIS3Dataset::BuildLabel() and drives
        //    the file-derived label counts/keys through CPLJsonObject::insert /
        //    add / operator[] while WRITING.  None of the accepted harnesses
        //    reach the write-side label builder; the generic translate fuzzer
        //    only reads.
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if (hISIS3 != nullptr)
        {
            // Cap raster dimensions so CreateCopy doesn't try to allocate huge
            // buffers unrelated to the label-building bug.
            GDALDatasetH poSrc = hSrcDS;
            int nXSize = GDALGetRasterXSize(poSrc);
            int nYSize = GDALGetRasterYSize(poSrc);
            int nBands = GDALGetRasterCount(poSrc);

            // Only attempt the copy for small, sane raster geometries; the
            // label metadata (where the bug lives) is copied regardless.
            if (nBands >= 0 && nXSize >= 0 && nYSize >= 0 &&
                static_cast<long long>(nXSize) * nYSize <= 4096 * 4096)
            {
                char** papszCO = nullptr;
                GDALDatasetH hDstDS = GDALCreateCopy(
                    hISIS3, "/vsimem/out.lbl", poSrc,
                    FALSE, papszCO, nullptr, nullptr);
                if (hDstDS != nullptr)
                {
                    // Accessing metadata forces the label structure to be
                    // materialised (operator[] / insert lookups).
                    char** papszMD = GDALGetMetadata(hDstDS, nullptr);
                    (void)papszMD;
                    GDALClose(hDstDS);
                }
                CSLDestroy(papszCO);

                // Clean up any files CreateCopy may have produced.
                VSIUnlink("/vsimem/out.lbl");
                VSIUnlink("/vsimem/out.cub");
            }
        }

        // 3) Also exercise the read-side label/metadata domains, which index
        //    the same CPLJsonObject tree by key (operator[]).
        char** papszDomains = GDALGetMetadataDomainList(hSrcDS);
        if (papszDomains != nullptr)
        {
            for (char** p = papszDomains; *p != nullptr; ++p)
            {
                char** papszMD = GDALGetMetadata(hSrcDS, *p);
                if (papszMD != nullptr)
                {
                    for (char** q = papszMD; *q != nullptr; ++q)
                    {
                        char* pszKey = nullptr;
                        const char* pszValue = CPLParseNameValue(*q, &pszKey);
                        (void)pszValue;
                        if (pszKey != nullptr)
                        {
                            // Re-index the same key back into the metadata tree.
                            const char* pszRead =
                                GDALGetMetadataItem(hSrcDS, pszKey, *p);
                            (void)pszRead;
                            CPLFree(pszKey);
                        }
                    }
                }
            }
            CSLDestroy(papszDomains);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}