#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// H4: g2_unpack4 — drive a GRIB2 message with a short/malformed section 4
// into the GRIB driver via the public GDAL raster open API. The fuzzer owns
// the PDS template number and section-4 length; a truncated section 4 or an
// unknown template with a trusted entry count makes gbits read past the
// message buffer (the same buffer sized at degrib2.cpp:916 as in the PoC).
//
// Route: GDALOpenEx(filename) -> GRIBDataset::Open -> GRIBRasterBand::ReadGribData
//        -> ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep -> g2_getfld
//        -> g2_unpack4 -> gbits.
//
// Anchor: the raw (data, size) bytes are written verbatim into an in-memory
// file and opened exactly as the GRIB driver sees them, so the recorded PoC
// remains a valid seed. We explore by also driving band reads (LoadData path)
// after a successful open.

#define MEM_FILENAME "/vsimem/grib_h4_test"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The GRIB2 container needs a minimal header to be taken by the driver.
    // We keep the fixed magic/version bytes and splice the fuzz bytes into
    // the body (which carries the section-4 fields that matter). But to keep
    // the recorded PoC a valid seed, we pass (data, size) through verbatim:
    // the PoC already contains a well-formed GRIB header and its own sections.
    //
    // So: write the raw bytes as-is. Mutations of the PoC will vary the
    // section-4 length octets and the PDS template number in place.

    if (size == 0)
        return 0;

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        // Restrict to the GRIB driver so the fuzzer spends its budget in the
        // region of interest rather than probing other drivers.
        const char *const apszDrivers[] = {"GRIB", nullptr};
        hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         apszDrivers, nullptr, nullptr);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS != nullptr)
    {
        try
        {
            const int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (hBand == nullptr)
                    continue;

                // Drive the band-read path (GRIBRasterBand::LoadData ->
                // ReadGribData -> ReadGrib2Record -> ... -> g2_unpack4),
                // a distinct entry into the same region from Open's probe.
                const int xs = GDALGetRasterBandXSize(hBand);
                const int ys = GDALGetRasterBandYSize(hBand);
                if (xs > 0 && ys > 0)
                {
                    // Read a single scanline to force a real unpack pass.
                    const int rx = (xs > 256) ? 256 : xs;
                    double *buf =
                        static_cast<double *>(VSIMalloc(sizeof(double) * rx));
                    if (buf != nullptr)
                    {
                        (void)GDALRasterIO(hBand, GF_Read, 0, 0, rx, 1, buf,
                                           rx, 1, GDT_Float64, 0, 0);
                        VSIFree(buf);
                    }
                }
            }
        }
        catch (...)
        {
            // fall through to cleanup
        }

        try
        {
            GDALClose(hDS);
        }
        catch (...)
        {
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}