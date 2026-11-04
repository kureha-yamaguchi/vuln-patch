#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        GDALAllRegister();
        bInit = true;
    }

    const char *pszMemFile = "/vsimem/lerc2_huffman_test";

    // Feed the raw bytes to GDAL EXACTLY like the reference harness:
    // VSIFileFromMemBuffer + GDALOpen, no re-encoding, no prefix.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( pszMemFile, GA_ReadOnly );
    if( hDS )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if( hBand == nullptr )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( hBand, &nBlockXSize, &nBlockYSize );
            if( nBlockYSize <= 0 )
                continue;
            if( nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                continue;

            // NEW ROUTE: drive the opened dataset into the decode region
            // through GDALGetRasterHistogram, which calls
            // GDALRasterBand::GetHistogram -> GetLockedBlockRef ->
            // GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress ->
            // Lerc2::Decode -> ReadTiles -> (Huffman path, H6) -> ReadTile.
            // This is a public entry point not used by prior harnesses.
            {
                GUIntBig anHisto[256];
                memset(anHisto, 0, sizeof(anHisto));
                GDALGetRasterHistogramEx(
                    hBand,
                    -0.5, 255.5,
                    256,
                    anHisto,
                    /*bIncludeOutOfRange=*/FALSE,
                    /*bApproxOK=*/FALSE,
                    /*pfnProgress=*/nullptr,
                    /*pProgressData=*/nullptr );
            }

            // Also take the direct checksum route (the anchor path that the
            // recorded PoC was shaped for) so the seeded PoC still drives the
            // same bytes into Decode. On the vulnerable build this reproduces
            // the known crash; on the fixed build the whole harness runs.
            GDALChecksumImage(
                hBand, 0, 0,
                std::min(1024, GDALGetRasterXSize(hDS)),
                std::min(1024, GDALGetRasterYSize(hDS)) );
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszMemFile);
    return 0;
}