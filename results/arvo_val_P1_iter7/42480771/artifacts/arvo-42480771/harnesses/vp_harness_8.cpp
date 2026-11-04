#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Build a GRIB2 container skeleton reaching Section 7, splicing fuzz bytes into
// the fields that control ndpts / nbits / section lengths. The first bytes of
// (data,size) are carried through verbatim (the recorded PoC is a full GRIB2
// message), so the PoC remains a valid seed; mutations then explore the
// ndpts-vs-buffer and nbits-vs-buffer assumptions along the band-read route.

static const char *MEM_FILENAME = "/vsimem/grib_h7_test";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // One-time GDAL init.
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }

    if (size < 16)
        return 0;

    // The PoC is a complete GRIB2 message beginning with "GRIB". We keep the
    // bytes-to-API mapping identical to the reference harness: the raw buffer
    // is handed to the driver through an in-memory VSI file, no re-encoding.
    // We only ensure the magic is present so the GRIB driver takes the branch,
    // letting the fuzzer start inside the right dialect.
    size_t buflen = size;
    uint8_t *buf = static_cast<uint8_t *>(CPLMalloc(buflen));
    if (!buf)
        return 0;
    memcpy(buf, data, buflen);

    // Force the GRIB magic so the dialect is selected even when the fuzzer
    // mutates the first bytes away. This keeps the route into GRIBDataset::Open
    // stable while leaving Section 3 (ndpts), Section 5 (nbits/idrsnum) and
    // Section 7 (lensec) fully under fuzzer control.
    if (buflen >= 4)
    {
        buf[0] = 'G';
        buf[1] = 'R';
        buf[2] = 'I';
        buf[3] = 'B';
    }
    // Byte 7 of Section 0 is the GRIB edition number; nudge it toward 2 so the
    // GRIB2 decode path (g2_getfld -> g2_unpack7 -> simunpack -> gbits) runs.
    if (buflen >= 8)
    {
        buf[7] = 2;
    }

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, reinterpret_cast<GByte *>(buf), buflen, TRUE /*takeOwnership*/);
    if (!fp)
    {
        CPLFree(buf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Route A: Open. This drives GRIBDataset::Open which performs the first-band
    // read (GRIBRasterBand::ReadGribData at Open time) — the PoC's original
    // path reaching g2_unpack7 -> simunpack -> gbits.
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER, nullptr, nullptr, nullptr);

    if (hDS)
    {
        const int nBands = GDALGetRasterCount(hDS);

        // Route B (NEW): force an explicit per-band raster read for every band.
        // This takes GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record
        // -> unpk_g2ncep -> g2_getfld -> g2_unpack7, i.e. the band/subgrid read
        // path (H8/H7) rather than the Open-time first-band read. If a fix only
        // guarded the Open-time read, this reaches the unchecked gbits path for
        // later bands/subgrids.
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Bound the amount of work; we only need one row to trigger decode.
            const int nReadX = (nXSize > 4096) ? 4096 : nXSize;

            double *rowA = static_cast<double *>(
                VSIMalloc(static_cast<size_t>(nReadX) * sizeof(double)));
            double *rowB = static_cast<double *>(
                VSIMalloc(static_cast<size_t>(nReadX) * sizeof(double)));
            if (rowA && rowB)
            {
                // Read the first scanline twice. The GRIB block cache should make
                // the second read return identical data: decode is deterministic.
                CPLErr eA = GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                                         rowA, nReadX, 1, GDT_Float64, 0, 0);
                CPLErr eB = GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                                         rowB, nReadX, 1, GDT_Float64, 0, 0);

                // Metamorphic / idempotence oracle: two reads of the same region
                // of the same band must agree bit-for-bit. A disagreement here is
                // not a sanitizer-detectable fault but indicates the decode path
                // consumed memory inconsistently (e.g. reading past the packed
                // buffer with uninitialised/shifting contents) — exactly the kind
                // of corruption the gbits over-read root cause can produce without
                // always tripping ASan.
                if (eA == CE_None && eB == CE_None)
                {
                    for (int k = 0; k < nReadX; ++k)
                    {
                        double va = rowA[k];
                        double vb = rowB[k];
                        // Compare raw bit patterns to catch NaN vs NaN too.
                        uint64_t ua, ub;
                        memcpy(&ua, &va, sizeof(ua));
                        memcpy(&ub, &vb, sizeof(ub));
                        if (ua != ub)
                        {
                            fprintf(stderr,
                                    "[oracle:grib_decode_nondeterministic] "
                                    "band %d col %d: read1=%g read2=%g "
                                    "(raw %016llx vs %016llx)\n",
                                    b, k, va, vb,
                                    (unsigned long long)ua,
                                    (unsigned long long)ub);
                            // Free before aborting to keep leak reporting clean.
                            VSIFree(rowA);
                            VSIFree(rowB);
                            std::abort();
                        }
                    }
                }
            }
            VSIFree(rowA);
            VSIFree(rowB);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}