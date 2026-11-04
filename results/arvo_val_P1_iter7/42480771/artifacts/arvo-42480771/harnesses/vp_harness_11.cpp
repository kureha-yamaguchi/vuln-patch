#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Route H9: drive an in-memory GRIB2 message through the public GDAL raster API
// (GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
//  unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits).
// The root cause under study: ReadGrib2Record allocates c_ipack from gribLen
// (SECT0 length) but the section-internal length fields (Section 3/5/7) are
// trusted and can reference more data than gribLen allocated, so gbits reads
// past the buffer.  This harness lets the fuzzer own gribLen and the section
// length fields, and adds an oracle that no sanitizer performs: it independently
// checks that no declared section length overruns the declared message length.

#define MEM_FILENAME "/vsimem/grib_h9"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

static inline uint32_t RdBE32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

// Oracle: walk the GRIB2 section framing the same way the library does
// (SECT0 gives the 8-byte-big-endian message length in bytes 8..15; sections
//  are [len:4][secnum:1]...), and verify that each declared section length
// stays within the declared message length.  A violation here is exactly the
// unchecked-length precondition that gbits relies on; reporting it catches a
// fix that merely clamps gbits instead of validating the framing.
static void FramingOracle(const uint8_t *msg, size_t avail)
{
    if (avail < 16) return;
    if (memcmp(msg, "GRIB", 4) != 0) return;
    if (msg[7] != 2) return;  // GRIB edition 2 only

    // 8-byte big-endian total message length at offset 8.
    uint64_t gribLen = 0;
    for (int i = 0; i < 8; i++)
        gribLen = (gribLen << 8) | msg[8 + i];

    if (gribLen == 0 || gribLen > (uint64_t)(16ULL * 1024 * 1024))
        return;  // implausible / unbounded; don't assert on garbage

    // If the declared message length exceeds what we actually have, the library
    // will allocate c_ipack from gribLen but read section data that isn't
    // present -- but that's the under-allocated case.  We focus on the
    // section-overruns-gribLen inconsistency instead.
    size_t pos = 16;  // after SECT0
    int guard = 0;
    while (pos + 5 <= avail && pos < (size_t)gribLen && guard++ < 64)
    {
        // "7777" terminator ?
        if (pos + 4 <= avail && memcmp(msg + pos, "7777", 4) == 0)
            break;

        uint32_t seclen = RdBE32(msg + pos);
        uint8_t secnum = msg[pos + 4];

        if (seclen < 5)
            break;  // malformed framing; nothing to assert

        // The core invariant: a section cannot claim to extend past the
        // declared message length gribLen.  If it does, g2clib will later
        // compute counts (ndpts, nbits) from this section and feed them to
        // gbits over a buffer sized from gribLen -> out-of-bounds read.
        if ((uint64_t)pos + (uint64_t)seclen > gribLen)
        {
            if (secnum >= 1 && secnum <= 7)
            {
                fprintf(stderr,
                        "[oracle:grib2-section-overruns-griblen] "
                        "section %u at offset %zu claims len %u, "
                        "but gribLen=%llu (end=%llu)\n",
                        (unsigned)secnum, pos, (unsigned)seclen,
                        (unsigned long long)gribLen,
                        (unsigned long long)((uint64_t)pos + seclen));
                std::abort();
            }
        }

        pos += seclen;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Build the variant container in the harness: fix the magic/version bytes
    // so the GRIB driver takes the Edition-2 branch, splice the fuzz bytes into
    // the fields that matter (gribLen at 8..15, and all later section bytes),
    // and let libFuzzer mutate the section-length fields freely.
    //
    // We keep the PoC's bytes-to-API mapping: the file bytes go to a
    // /vsimem file that GDALOpenEx reads, exactly as the reference harness
    // feeds (data,size) to the dataset opener -- so the recorded PoC remains a
    // valid seed.  We only normalise the fixed header fields so the fuzzer
    // starts inside the GRIB2 dialect instead of having to rediscover it.
    uint8_t *msg = static_cast<uint8_t *>(malloc(size));
    if (!msg)
        return 0;
    memcpy(msg, data, size);

    // Fixed GRIB2 Section 0 skeleton the driver's Identify/ReadSECT0 needs.
    msg[0] = 'G';
    msg[1] = 'R';
    msg[2] = 'I';
    msg[3] = 'B';
    // bytes 4,5 reserved; byte 6 = discipline (fuzzer-owned); byte 7 = edition.
    msg[7] = 2;  // GRIB edition 2

    // Run the oracle on the (now header-normalised) message before opening.
    FramingOracle(msg, size);

    // Hand the bytes to the real public API over an in-memory file.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, reinterpret_cast<GByte *>(msg), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // GDAL_OF_RASTER: route into GRIBDataset::Open -> ReadGribData ->
    // ReadGrib2Record (the H9 allocation/framing site).
    GDALDatasetH hDS =
        GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                   nullptr, nullptr, nullptr);

    if (hDS)
    {
        // Drive the band-read path too (GRIBRasterBand::LoadData via block
        // read), which re-enters ReadGrib2Record for the chosen subgrid -- a
        // second route into the same framing/length-trust region that the
        // Open-time first-band read may not cover.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;

            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBX > 0 && nBY > 0 &&
                (int64_t)nBX * nBY <= 16 * 1024 * 1024)
            {
                // GDALReadBlock pulls GRIBRasterBand::LoadData -> ReadGribData
                // -> ReadGrib2Record for this band's subgrid.
                void *buf = VSIMalloc((size_t)nBX * nBY * sizeof(double));
                if (buf)
                {
                    GDALReadBlock(hBand, 0, 0, buf);
                    VSIFree(buf);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);  // frees the buffer we handed to the mem file
    return 0;
}