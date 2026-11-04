/******************************************************************************
 * GRIB2 variant-analysis fuzz harness.
 *
 * Root cause under study: g2clib's gbits()/simunpack() read packed data bits
 * out of a buffer whose size is derived from ndpts (number of data points) and
 * nbits (bits per value) taken from the Data Representation Template, WITHOUT
 * validating that ndpts*nbits bits actually fit inside Section 7 of the GRIB2
 * message. The heap-buffer-overflow is a READ past the end of the Section-7
 * buffer allocated in ReadGrib2Record (degrib2.cpp:916).
 *
 * The crash is reached only through the GRIB driver, which is a raster driver
 * opened via GDALOpenEx (not the OGR vector path). So this harness registers
 * all GDAL drivers and drives the fuzzed bytes through GDALOpenEx -> the GRIB
 * driver -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> unpk_grib2
 * -> ... -> g2_getfld -> g2_unpack7 -> simunpack -> gbits.
 *
 * We keep the reference harness's bytes-to-API mapping: the raw (data,size)
 * bytes are placed verbatim into an in-memory file and handed to the open
 * routine, no length prefix / no re-encoding. The recorded GRIB PoC therefore
 * remains a valid seed.
 *
 * To EXPLORE around the anchor we additionally force reads of the raster
 * bands (RasterIO), which drives GRIBRasterBand::LoadData -> ReadGribData,
 * a second independent path into the same unpack chain that the generic
 * open-only path does not exercise.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/grib_fuzz.grib2"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    if (argc && *argc > 0 && argv && *argv) {
        const char *exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    // During fuzzing the GRIB driver's Identify() is bypassed, but keeping
    // this consistent with the production config.
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Guard against pathological tiny inputs; the GRIB Section 0 alone is
    // 16 bytes, and reaching the unpack chain needs a full (if malformed)
    // message, but let the driver reject short ones rather than guessing here.
    if (size == 0 || size > (50u * 1024u * 1024u))
        return 0;

    static bool bRegistered = false;
    if (!bRegistered) {
        GDALAllRegister();
        bRegistered = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Keep the reference harness's bytes-to-API mapping: raw bytes verbatim
    // into an in-memory file, no length prefix, no re-encoding. FALSE => the
    // buffer is not taken over, GDAL must not free it.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    // Restrict to the GRIB driver to concentrate the fuzzer on the touched
    // region, but still go through the real public open API.
    const char *const apszAllowed[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowed, nullptr, nullptr);

    if (hDS != nullptr) {
        // EXPLORE: drive the second path into the unpack chain via band reads
        // (GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record -> ...).
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands && iBand <= 16; ++iBand) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Clamp the read window so we do not allocate an absurd buffer,
            // but still request a real block so LoadData() unpacks data.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            int nReadY = nYSize > 256 ? 256 : nYSize;

            // Read at native resolution into a small output buffer; this
            // forces the band to materialise (and thus unpack) its data.
            size_t nBufSize =
                static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY) *
                sizeof(double);
            if (nBufSize == 0 || nBufSize > (16u * 1024u * 1024u))
                continue;

            void *pBuf = VSIMalloc(nBufSize);
            if (pBuf == nullptr)
                continue;

            CPLErr eErr = GDALRasterIO(
                hBand, GF_Read, 0, 0, nReadX, nReadY,
                pBuf, nReadX, nReadY, GDT_Float64, 0, 0);
            (void)eErr;

            VSIFree(pBuf);
        }

        GDALClose(hDS);
    }

    VSIUnlink(MEM_FILENAME);

    CPLPopErrorHandler();
    CPLErrorReset();
    return 0;
}