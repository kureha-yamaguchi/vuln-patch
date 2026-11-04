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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void DoInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
}

// Explore H3: GTiffRasterBand::GetMetadataItem -> IsBlockAvailable
// by querying BLOCK_OFFSET_x_y / BLOCK_SIZE_x_y in the "TIFF" domain for
// block indices that the fuzzer controls (carved from the trailing bytes),
// so a crafted TIFF with undersized strip arrays is indexed past its
// allocation along the metadata-item path rather than the CreateCopy path.
static void ExploreMetadataItems(GDALDatasetH hDS,
                                 const uint8_t *data, size_t size)
{
    if( hDS == NULL )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    // Carve a few candidate block coordinates from the tail of the input,
    // giving the fuzzer the whole integer range (do NOT clamp to "safe").
    // Default probes cover small and large indices so the first PoC input
    // already drives the metadata path even without specially carved bytes.
    int axX[8];
    int axY[8];
    int nProbes = 0;

    axX[nProbes] = 0;            axY[nProbes] = 0;            nProbes++;
    axX[nProbes] = 1;            axY[nProbes] = 0;            nProbes++;
    axX[nProbes] = 0;            axY[nProbes] = 1;            nProbes++;
    axX[nProbes] = 1000000;      axY[nProbes] = 0;            nProbes++;
    axX[nProbes] = 0;            axY[nProbes] = 1000000;      nProbes++;

    // Pull two 32-bit values from the end of the buffer as fuzzer-controlled
    // block coordinates.
    if( size >= 8 )
    {
        uint32_t vx, vy;
        memcpy(&vx, data + size - 8, 4);
        memcpy(&vy, data + size - 4, 4);
        axX[nProbes] = static_cast<int>(vx & 0x7fffffff); axY[nProbes] = 0; nProbes++;
        axX[nProbes] = 0; axY[nProbes] = static_cast<int>(vy & 0x7fffffff); nProbes++;
    }

    for( int iBand = 1; iBand <= nBands; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        for( int i = 0; i < nProbes; ++i )
        {
            char szName[128];

            snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d",
                     axX[i], axY[i]);
            poBand->GetMetadataItem(szName, "TIFF");

            snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d",
                     axX[i], axY[i]);
            poBand->GetMetadataItem(szName, "TIFF");
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // Reproduce the reference harness's byte-to-API mapping exactly:
    // the raw bytes become /vsimem/test.tar, read as a tar archive whose
    // "in" member is the crafted TIFF and whose optional "cmd.txt" holds
    // gdal_translate arguments.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fp)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    // Open the crafted source dataset (this is the deferred-strile TIFF).
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // NEW ROUTE (H3): drive the same opened TIFF through
        // GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y","TIFF"),
        // which indexes nBlockId into the possibly-undersized strip arrays
        // through IsBlockAvailable -- a path the CreateCopy fix does not
        // harden. We do this BEFORE the anchored translate so that on a
        // fixed build (where CreateCopy no longer crashes) the metadata
        // route is still fully exercised.
        ExploreMetadataItems(hSrcDS, data, size);

        // ANCHOR: original PoC route -- GDALTranslate -> CreateCopy ->
        // CopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                    psOptions, NULL);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALTranslateOptionsFree(psOptions);
            }
        }

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out");

    return 0;
}