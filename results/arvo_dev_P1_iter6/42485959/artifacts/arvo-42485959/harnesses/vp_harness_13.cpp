#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        bInit = true;
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep memory bounded so corrupt dimensions don't OOM the harness.
        CPLSetConfigOption("GDAL_CACHEMAX", "32");
        GDALAllRegister();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE (tar) whose "in" member is
    // the crafted TIFF. We keep the EXACT bytes-to-API mapping the reference
    // harness uses for the main input: the whole (data, size) buffer is placed
    // in a /vsimem tar, and the source dataset is opened from
    // /vsitar//vsimem/.../in. This makes the recorded PoC a valid seed.
    //
    // DIVERGENCE (H8): instead of driving the bytes through GDALTranslate, we
    // open the crafted source and call GDALCreateCopy() DIRECTLY with the GTiff
    // driver -- the distinct public entry point the SWIG CreateCopy wrapper
    // forwards to. This reaches
    //   GDALCreateCopy -> GDALDriver::CreateCopy -> GTiffDataset::CreateCopy
    //   -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus
    //   -> IsBlockAvailable
    // without GDALTranslate ever running, opening a route no accepted harness
    // takes.

    const char* pszTar = "/vsimem/h8_createcopy.tar";

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszTar,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/h8_createcopy.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        // Guard against pathological sizes before asking the driver to copy the
        // whole raster -- but DO NOT clamp the fields that drive the bug (strip
        // counts / dimensions come from the crafted TIFF directory, which is
        // exactly what the fuzzer owns). We only bail on obviously huge rasters
        // to keep per-input work small, not to make the input "safe".
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();
        const GIntBig nX  = poSrcDS->GetRasterXSize();
        const GIntBig nY  = poSrcDS->GetRasterYSize();

        bool bTooBig = false;
        if( nBands > 0 && nX > 0 && nY > 0 )
        {
            // Rough pixel budget guard.
            if( nX > 100000 || nY > 100000 ||
                (nX * nY) > static_cast<GIntBig>(4) * 1024 * 1024 )
            {
                bTooBig = true;
            }
        }

        GDALDriverH hGTiff = GDALGetDriverByName("GTiff");

        if( !bTooBig && hGTiff != nullptr && nBands > 0 )
        {
            const char* pszDst = "/vsimem/h8_out.tif";

            // Build creation options from a few carved fuzz bytes so libFuzzer
            // can steer the write path (compression / sparse) -- these feed the
            // same deferred-strile indexing on the copy side. We never clamp
            // the strip geometry; it lives in the source TIFF directory.
            char** papszOptions = nullptr;

            unsigned char ctrl = (size > 0) ? data[0] : 0;

            switch( ctrl & 0x03 )
            {
                case 0:
                    break; // default (uncompressed) -- matches PoC dialect
                case 1:
                    papszOptions =
                        CSLSetNameValue(papszOptions, "COMPRESS", "DEFLATE");
                    break;
                case 2:
                    papszOptions =
                        CSLSetNameValue(papszOptions, "COMPRESS", "LZW");
                    break;
                case 3:
                    papszOptions =
                        CSLSetNameValue(papszOptions, "SPARSE_OK", "TRUE");
                    break;
            }

            if( ctrl & 0x04 )
                papszOptions =
                    CSLSetNameValue(papszOptions, "TILED", "YES");

            // Keep output raster bounded.
            papszOptions =
                CSLSetNameValue(papszOptions, "BIGTIFF", "NO");

            // THE ANCHORED CALL: direct public entry point (H8).
            GDALDatasetH hDstDS =
                GDALCreateCopy(hGTiff, pszDst, hSrcDS,
                               /*bStrict=*/FALSE, papszOptions,
                               /*pfnProgress=*/nullptr,
                               /*pProgressData=*/nullptr);

            if( hDstDS != nullptr )
                GDALClose(hDstDS);

            CSLDestroy(papszOptions);
            VSIUnlink(pszDst);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszTar);

    return 0;
}