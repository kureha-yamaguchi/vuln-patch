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

// Output drivers whose CreateCopy either IS DefaultCreateCopy or explicitly
// routes through GDALDatasetCopyWholeRaster (the H7 variant: force the generic
// whole-raster copy loop to walk the source blocks, driving IGetDataCoverageStatus
// -> IsBlockAvailable on the under-sized deferred-strile arrays).
static const char* const kDrivers[] = {
    "EHdr",   // uses DefaultCreateCopy
    "HFA",    // HFADataset::CreateCopy -> GDALDatasetCopyWholeRaster
    "ISIS3",  // ISIS3Dataset::CreateCopy -> GDALDatasetCopyWholeRaster
    "ENVI",   // DefaultCreateCopy
    "GTiff",  // the original (GTiffDataset::CreateCopy) route, kept as anchor
    "BMP",
    "PNM",
    "SGI"
};
static const int kNumDrivers = (int)(sizeof(kDrivers) / sizeof(kDrivers[0]));

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's byte->API mapping EXACTLY: the whole (data,size)
    // buffer is the FUZZER_FRIENDLY_ARCHIVE tar, materialised in /vsimem and read
    // back through /vsitar. Do NOT consume a prefix from the tar bytes.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Pick the forced output driver from a stable function of the input content,
    // so the fuzzer's mutations explore the different DefaultCreateCopy /
    // GDALDatasetCopyWholeRaster routes while the tar bytes themselves stay intact.
    unsigned sel = 0;
    for( size_t i = 0; i < size && i < 64; ++i )
        sel = sel * 131u + data[i];
    const char* pszOutDriver = kDrivers[ sel % (unsigned)kNumDrivers ];

    // Open the source TIFF exactly like the reference harness.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        // Build translate options that force the alternate output driver, which
        // routes CreateCopy through DefaultCreateCopy -> GDALDatasetCopyWholeRaster.
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, pszOutDriver);

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            // The whole-raster copy loop iterates every source block id and calls
            // IGetDataCoverageStatus -> IsBlockAvailable on the source band; the
            // deferred-strile arrays sized by TIFFReadDirEntryLong8ArrayWithLimit
            // may be undersized relative to td_nstrips / nBlocksPerBand.
            const char* pszDest = "/vsimem/out.dst";
            VSIUnlink(pszDest);

            GDALDatasetH hOutDS =
                GDALTranslate( pszDest, hSrcDS, psOptions, NULL );
            if( hOutDS != NULL )
                GDALClose( hOutDS );

            VSIUnlink(pszDest);
            GDALTranslateOptionsFree(psOptions);
        }

        CSLDestroy(papszArgv);

        // Also exercise the generic whole-raster copy directly as a second route:
        // open the same source again and drive GDALDatasetCopyWholeRaster against
        // a MEM destination of matching geometry, so the copy loop walks the source
        // blocks (IsBlockAvailable per block) independent of any driver CreateCopy.
        GDALDatasetH hSrc2 = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrc2 != NULL )
        {
            GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrc2);
            const int nXSize = poSrc->GetRasterXSize();
            const int nYSize = poSrc->GetRasterYSize();
            const int nBands = poSrc->GetRasterCount();

            // Keep the destination tiny enough to be cheap but equal in geometry;
            // only proceed when dimensions are sane and bounded.
            if( nBands > 0 && nBands < 64 &&
                nXSize > 0 && nYSize > 0 &&
                (static_cast<long long>(nXSize) * nYSize) < (1LL << 20) )
            {
                GDALDataType eDT = poSrc->GetRasterBand(1)->GetRasterDataType();
                GDALDriverH hMEM = GDALGetDriverByName("MEM");
                if( hMEM != NULL )
                {
                    GDALDatasetH hMemDS =
                        GDALCreate( hMEM, "/vsimem/memcopy",
                                    nXSize, nYSize, nBands, eDT, NULL );
                    if( hMemDS != NULL )
                    {
                        // Direct entry into the under-fuzzed region frame.
                        GDALDatasetCopyWholeRaster( hSrc2, hMemDS,
                                                    NULL, NULL, NULL );
                        GDALClose( hMemDS );
                    }
                }
            }
            GDALClose( hSrc2 );
        }

        GDALClose( hSrcDS );
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}