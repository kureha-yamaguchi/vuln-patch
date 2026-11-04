/******************************************************************************
 * Sibling-bug harness for the GRIB2 g2clib gbits() heap-buffer-overflow.
 *
 * Root cause: g2_unpack7 -> simunpack -> gbits walks the packed Section 7
 * bit-string using (ndpts, nbits) taken from the GRIB2 metadata, but never
 * validates those counts against the actual number of bytes allocated for the
 * section. gbits then reads past the end of the section buffer. Any path that
 * drives the GRIB2 decoder with an under-sized Section 7 relative to the
 * declared ndpts/nbits exercises the same assumption, so we open the fuzzed
 * blob as a GRIB dataset through the public GDAL API and force band data to be
 * read (which is exactly what GRIBDataset::Open -> ReadGribData ->
 * ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack -> gbits does).
 *
 * The reference target maps (data,size) into an in-memory VSI file and opens
 * it; we keep that mapping verbatim so the recorded PoC remains a valid seed,
 * then diverge by using the raster open path (GDAL_OF_RASTER) and by pulling
 * data out of the bands via RasterIO / LoadData, which the generic OGR target
 * never does.
 ******************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"
#include "gdal_priv.h"

#define MEM_FILENAME "/vsimem/gribtest.grib2"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Make sure the GRIB driver (and all others) are available.
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // The GRIB SECT0 magic plus edition fields need at least this many bytes
    // before anything interesting happens; cheap early bail-out.
    if (size < 16)
        return 0;

    // Same bytes-to-API mapping as the reference harness: hand the raw buffer
    // to a VSI memory file with no re-encoding or length prefix, so the
    // recorded PoC stays a valid seed.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Drive the raster open path explicitly, routing straight into
    // GRIBDataset::Open -> GRIBRasterBand::ReadGribData -> ReadGrib2Record ->
    // g2_getfld -> g2_unpack7 -> simunpack -> gbits.
    const char *const apszDrivers[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // GRIBDataset::Open already reads the first band's data. Explore the
        // remaining bands and re-trigger reads through RasterIO so that every
        // subgrid in the message is unpacked (each subgrid is a fresh call
        // into the gbits bit-walker with its own ndpts/nbits).
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Clamp the window so we never ask for a pathological allocation,
            // but still force the decoder to unpack real data.
            int nReadX = nXSize;
            int nReadY = nYSize;
            if (nReadX > 256)
                nReadX = 256;
            if (nReadY > 256)
                nReadY = 256;

            // Read one scanline block and one small 2D window; both force the
            // GRIB loader to decode Section 7 for this band.
            {
                std::vector<double> line(static_cast<size_t>(nReadX));
                GDALRasterIO(hBand, GF_Read,
                             0, 0, nReadX, 1,
                             line.data(), nReadX, 1,
                             GDT_Float64, 0, 0);
            }
            {
                const size_t n = static_cast<size_t>(nReadX) *
                                 static_cast<size_t>(nReadY);
                std::vector<double> block(n);
                GDALRasterIO(hBand, GF_Read,
                             0, 0, nReadX, nReadY,
                             block.data(), nReadX, nReadY,
                             GDT_Float64, 0, 0);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}