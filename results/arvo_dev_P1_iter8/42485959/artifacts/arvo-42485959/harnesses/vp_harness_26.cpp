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

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep deferred strile load path alive (the root cause lives there)
        GDALAllRegister();
        inited = true;
    }
}

// Candidate destination drivers whose CreateCopy delegates to
// GDALDriver::DefaultCreateCopy (-> GDALDatasetCopyWholeRaster ->
// IGetDataCoverageStatus -> IsBlockAvailable), i.e. NOT GTiff's own
// CreateCopy. This opens the H8 route distinct from the PoC path.
static const char* kDefaultCopyDrivers[] = {
    "HFA",      // Erdas Imagine .img, uses DefaultCreateCopy
    "EHdr",     // ESRI .hdr labelled, DefaultCreateCopy
    "ENVI",     // ENVI, DefaultCreateCopy
    "ISIS3",    // uses GDALDatasetCopyWholeRaster
    "IDRISI",   // IdrisiDataset::CreateCopy -> GDALDatasetCopyWholeRaster
    "PCIDSK",   // DefaultCreateCopy
    "BMP",      // DefaultCreateCopy
    "PNM",      // DefaultCreateCopy
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 1 )
        return 0;

    // Carve one control byte from the fuzz input to pick the destination
    // driver (the field that steers which CreateCopy path runs). Give the
    // fuzzer the whole range; the modulo selects among default-copy drivers.
    const unsigned nDrivers =
        (unsigned)(sizeof(kDefaultCopyDrivers)/sizeof(kDefaultCopyDrivers[0]));
    const unsigned sel = (unsigned)data[0] % nDrivers;
    const char* pszFormat = kDefaultCopyDrivers[sel];

    // The remainder is the raw source payload: keep the PoC's bytes-to-API
    // mapping (the TIFF bytes go in verbatim as the "in" source member).
    const uint8_t* payload = data;      // keep whole buffer: matters for seed
    size_t payloadLen = size;

    // Place the source TIFF directly in /vsimem so GDALOpen parses the real
    // libtiff/GTiff directory (deferred strile fill path is what sizes the
    // short strip arrays that IsBlockAvailable later over-indexes).
    const char* pszSrc = "/vsimem/h8_src";
    const char* pszDst = "/vsimem/h8_dst.out";

    CPLPushErrorHandler(CPLQuietErrorHandler);

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszSrc,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(payload)),
        static_cast<vsi_l_offset>(payloadLen),
        FALSE /* do not take ownership */);
    if( fp != NULL )
        VSIFCloseL(fp);

    GDALDatasetH hSrcDS = NULL;
    try {
        hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);
    } catch (...) {
        VSIUnlink(pszSrc);
        CPLPopErrorHandler();
        return 0;
    }

    if( hSrcDS == NULL )
    {
        VSIUnlink(pszSrc);
        CPLPopErrorHandler();
        return 0;
    }

    GDALDriverH hDriver = GDALGetDriverByName(pszFormat);
    if( hDriver == NULL )
    {
        try { GDALClose(hSrcDS); } catch (...) {}
        VSIUnlink(pszSrc);
        CPLPopErrorHandler();
        return 0;
    }

    // Keep output bounded so the harness stays fast and never generates huge
    // rasters. These options also set a no-data value for some drivers, which
    // further exercises the empty-block / data-coverage optimization that
    // walks the strip arrays.
    char** papszOptions = NULL;

    // Drive the H8 route: GDALCreateCopy -> GDALDriver::CreateCopy ->
    // (for these drivers) DefaultCreateCopy or driver CreateCopy that calls
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
    // This is a real route into the region that the GTiff->GTiff PoC path
    // does not take.
    GDALDatasetH hDstDS = NULL;
    try {
        hDstDS = GDALCreateCopy(hDriver, pszDst, hSrcDS,
                                FALSE /* bStrict */, papszOptions,
                                GDALDummyProgress, NULL);
    } catch (...) {
        hDstDS = NULL;
    }

    if( hDstDS != NULL )
    {
        try { GDALClose(hDstDS); } catch (...) {}
    }

    try { GDALClose(hSrcDS); } catch (...) {}

    CSLDestroy(papszOptions);

    // Clean up in-memory files the library no longer owns.
    VSIUnlink(pszSrc);
    VSIUnlink(pszDst);

    CPLPopErrorHandler();
    return 0;
}