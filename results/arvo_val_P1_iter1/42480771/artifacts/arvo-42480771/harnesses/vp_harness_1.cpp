/******************************************************************************
 * GRIB2 decoder sibling-bug harness for OSS-Fuzz (GDAL).
 *
 * ROOT CAUSE under analysis:
 *   gbits() in g2clib reads from the packed-data buffer (`cpack`/`in`) using
 *   bit offsets derived entirely from attacker-controlled template values
 *   (nbits == idrstmpl[3]) and ndpts, with NO check that the computed byte
 *   index (l_index = nbit/8) stays within the buffer that ReadGrib2Record
 *   allocated (degrib2.cpp:916). Section 7's declared length and the actual
 *   file length are never reconciled against ndpts*nbits, so simunpack /
 *   comunpack / pngunpack / etc. all walk off the end reading packed bits.
 *
 * SIBLING SEARCH: drive arbitrary GRIB2 byte streams through the public
 * GDAL open path (GDALOpenEx -> GRIBDataset::Open -> ReadGribData ->
 * ReadGrib2Record -> unpk_grib2 -> g2_getfld -> g2_unpack7 -> {simunpack,
 * comunpack, pngunpack, specunpack, jpcunpack} -> gbits/gbit). Any input
 * whose section-5 template + ndpts exceed the real packed-data size is a
 * sibling of the recorded PoC.
 *
 * ANCHOR: same bytes-to-API mapping as the reference harness: the raw
 * (data,size) buffer is exposed as a /vsimem file and opened via the GDAL
 * open API. We additionally force the GRIB driver and exercise the raster
 * read path (which the generic OGR harness never touches), pushing the same
 * parsed state deeper into the degrib unpackers.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_string.h"
#include "cpl_vsi.h"

#define GRIB_MEM_FILENAME "/vsimem/grib_sibling_fuzz.grib2"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    if (argc && *argc > 0 && argv && *argv)
    {
        const char *exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    // Keep unit normalization enabled by default; it drives extra code in
    // ReadGrib2Record, but is cheap. Register everything once.
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    // The GRIB driver inspects poOpenInfo->pabyHeader; make sure the first
    // bytes look like a GRIB message so Identify()/ReadSECT0 lets us through
    // to the vulnerable unpack path. We DO NOT re-encode the PoC: if the input
    // already begins with "GRIB", we pass it through unchanged (this is the
    // case for the seed). Otherwise we still try as-is first, then a stamped
    // variant, so mutated inputs that lost the magic can still reach the
    // decoder via a second attempt.
    const bool bHasMagic =
        (size >= 4 && memcmp(data, "GRIB", 4) == 0);

    // Register behavior is idempotent; ensure driver is present even if
    // LLVMFuzzerInitialize was not called (defensive).
    GDALDriverH hGRIB = GDALGetDriverByName("GRIB");
    if (hGRIB == nullptr)
    {
        GDALAllRegister();
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const apszAllowedDrivers[] = { "GRIB", nullptr };

    // ---- Pass 1: raw bytes, exact PoC mapping (anchor) ----
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            GRIB_MEM_FILENAME,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if (fp != nullptr)
        {
            VSIFCloseL(fp);

            GDALDatasetH hDS = GDALOpenEx(
                GRIB_MEM_FILENAME,
                GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
                apszAllowedDrivers, nullptr, nullptr);

            if (hDS != nullptr)
            {
                // Drive the raster read path: ReadGribData / LoadData ->
                // ReadGrib2Record -> g2_getfld -> g2_unpack7 -> gbits.
                const int nBands = GDALGetRasterCount(hDS);
                for (int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand)
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                    if (hBand == nullptr)
                        continue;

                    int nXSize = GDALGetRasterBandXSize(hBand);
                    int nYSize = GDALGetRasterBandYSize(hBand);
                    if (nXSize <= 0 || nYSize <= 0)
                        continue;

                    // Cap the amount of data we materialize but still force a
                    // real decode of at least one scanline / block.
                    int nReadX = nXSize > 4096 ? 4096 : nXSize;
                    int nReadY = nYSize > 4096 ? 4096 : nYSize;
                    if (static_cast<size_t>(nReadX) * nReadY > (1u << 22))
                    {
                        // Keep total pixels bounded.
                        nReadY = 1;
                        if (nReadX > 4096) nReadX = 4096;
                    }

                    size_t nPixels = static_cast<size_t>(nReadX) * nReadY;
                    double *padfScan =
                        static_cast<double *>(VSIMalloc(nPixels * sizeof(double)));
                    if (padfScan != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                                     padfScan, nReadX, nReadY, GDT_Float64,
                                     0, 0);
                        VSIFree(padfScan);
                    }
                }

                GDALClose(hDS);
            }
        }
        VSIUnlink(GRIB_MEM_FILENAME);
    }

    // ---- Pass 2: if the mutated input lost the GRIB magic, stamp it and
    // retry so that mutations of template/length fields still reach the
    // same degrib unpackers (where the root cause lives). ----
    if (!bHasMagic && size >= 16)
    {
        uint8_t *stamped = static_cast<uint8_t *>(malloc(size));
        if (stamped != nullptr)
        {
            memcpy(stamped, data, size);
            // Force "GRIB" magic and edition 2 (byte 7) to satisfy the
            // SECT0 probe, leaving the rest attacker-controlled.
            stamped[0] = 'G';
            stamped[1] = 'R';
            stamped[2] = 'I';
            stamped[3] = 'B';
            stamped[7] = 0x02;

            VSILFILE *fp = VSIFileFromMemBuffer(
                GRIB_MEM_FILENAME, reinterpret_cast<GByte *>(stamped),
                static_cast<vsi_l_offset>(size), FALSE);
            if (fp != nullptr)
            {
                VSIFCloseL(fp);

                GDALDatasetH hDS = GDALOpenEx(
                    GRIB_MEM_FILENAME,
                    GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
                    apszAllowedDrivers, nullptr, nullptr);

                if (hDS != nullptr)
                {
                    const int nBands = GDALGetRasterCount(hDS);
                    for (int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand)
                    {
                        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                        if (hBand == nullptr)
                            continue;
                        int nXSize = GDALGetRasterBandXSize(hBand);
                        if (nXSize <= 0)
                            continue;
                        int nReadX = nXSize > 4096 ? 4096 : nXSize;
                        double *padfScan = static_cast<double *>(
                            VSIMalloc(static_cast<size_t>(nReadX) *
                                      sizeof(double)));
                        if (padfScan != nullptr)
                        {
                            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                                         padfScan, nReadX, 1, GDT_Float64,
                                         0, 0);
                            VSIFree(padfScan);
                        }
                    }
                    GDALClose(hDS);
                }
            }
            VSIUnlink(GRIB_MEM_FILENAME);
            free(stamped);
        }
    }

    CPLPopErrorHandler();
    return 0;
}