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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv) {
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

// H1 route: drive the same deferred-strile GTiff state directly into
// GTiffRasterBand::IReadBlock (which calls GTiffDataset::IsBlockAvailable)
// instead of via CopyWholeRaster. We open the source dataset the same way the
// reference harness feeds the PoC, then read raster blocks directly on each
// band so IReadBlock runs with block ids that exceed the deferred-strile
// array length. This opens a new route into IsBlockAvailable without going
// through GTiffDataset::CreateCopy / GDALDatasetCopyWholeRaster.
static void ExploreReadBlocksDirect() {
    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    } catch (...) {
        return;
    }
    if (hDS == NULL)
        return;

    try {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
        const int nBands = poDS->GetRasterCount();
        if (nBands <= 0) {
            GDALClose(hDS);
            return;
        }

        // Only exercise the first band to keep per-input work tiny.
        GDALRasterBand* poBand = poDS->GetRasterBand(1);
        if (poBand == NULL) {
            GDALClose(hDS);
            return;
        }

        int nBXSize = 0, nBYSize = 0;
        poBand->GetBlockSize(&nBXSize, &nBYSize);
        if (nBXSize <= 0 || nBYSize <= 0) {
            GDALClose(hDS);
            return;
        }

        const int nXSize = poBand->GetXSize();
        const int nYSize = poBand->GetYSize();
        if (nXSize <= 0 || nYSize <= 0) {
            GDALClose(hDS);
            return;
        }

        // Guard against pathological block sizes that would blow up the
        // block cache: skip reading if a single block is larger than 4 MB
        // worth of samples.
        const long long nBlockPixels =
            static_cast<long long>(nBXSize) * static_cast<long long>(nBYSize);
        if (nBlockPixels > (4LL * 1024 * 1024)) {
            GDALClose(hDS);
            return;
        }

        const int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
        const int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;
        if (nBlocksPerRow <= 0 || nBlocksPerCol <= 0) {
            GDALClose(hDS);
            return;
        }

        // Cap total blocks read to a small number so we never fill the cache.
        int nRead = 0;
        const int kMaxBlocks = 16;
        for (int iY = 0; iY < nBlocksPerCol && nRead < kMaxBlocks; ++iY) {
            for (int iX = 0; iX < nBlocksPerRow && nRead < kMaxBlocks; ++iX) {
                GDALRasterBlock* poBlock = NULL;
                try {
                    // GetLockedBlockRef -> IReadBlock -> IsBlockAvailable.
                    poBlock = poBand->GetLockedBlockRef(iX, iY, FALSE);
                } catch (...) {
                    GDALClose(hDS);
                    return;
                }
                if (poBlock != NULL) {
                    poBlock->DropLock();
                    // Immediately flush so the cache does not accumulate.
                    poBand->FlushCache();
                }
                ++nRead;
            }
        }
    } catch (...) {
        GDALClose(hDS);
        return;
    }

    GDALClose(hDS);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Feed the PoC bytes to the API EXACTLY as the reference harness does:
    // wrap them as the in-memory tar and run GDALTranslate from cmd.txt.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp != NULL)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- New route first: drive the same source state directly into
    // GTiffRasterBand::IReadBlock (H1) before the known CreateCopy path. ----
    ExploreReadBlocksDirect();

    // ---- Then the reference mapping: GDALTranslate (anchor for the PoC). ----
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if (fp != NULL) {
        const char* pszLine = NULL;
        while ((pszLine = CPLReadLineL(fp)) != NULL) {
            if (!EQUAL(pszLine, "-limit_outsize"))
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if (papszArgv != NULL) {
        GDALTranslateOptions* psOptions = NULL;
        try {
            psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
        } catch (...) {
            CSLDestroy(papszArgv);
            CPLPopErrorHandler();
            VSIUnlink("/vsimem/test.tar");
            return 0;
        }

        if (psOptions) {
            GDALDatasetH hSrcDS = NULL;
            try {
                hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
            } catch (...) {
                hSrcDS = NULL;
            }

            if (hSrcDS != NULL) {
                GDALDatasetH hOutDS = NULL;
                try {
                    hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                           psOptions, NULL);
                } catch (...) {
                    hOutDS = NULL;
                }
                if (hOutDS != NULL) {
                    try {
                        GDALClose(hOutDS);
                    } catch (...) {
                    }
                    VSIUnlink("/vsimem/out");
                }
                try {
                    GDALClose(hSrcDS);
                } catch (...) {
                }
            }

            GDALTranslateOptionsFree(psOptions);
        }

        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}